//! The relay (ADR-050, D6): per forward a listener on `127.0.0.1:<port>`,
//! each accepted connection relayed to the broker's Unix socket, all in one
//! single-threaded `poll` loop, so the shim is one task of the pod's
//! `pids.max` whatever the traffic.
//!
//! - At most [`MAX_CONNECTIONS`] connections per forward: the egress
//!   proxy's `max_connections` (ADR-006 D9). While a forward is at its cap
//!   its listener is not polled, and the next client waits in the listen
//!   backlog until a connection closes.
//! - A [`BUFFER`] of 16 KiB per direction: one TLS plaintext fragment
//!   (2^14). A direction whose buffer is full stops reading, so a peer
//!   that does not read slows the writer instead of growing the shim.
//! - Half-close is carried over: once one side's stream has ended and the
//!   buffer towards the other side has drained, the other side gets
//!   `shutdown(Write)`. A connection closes when both directions have
//!   ended, or at once on any read or write error or reset, and a client
//!   whose broker refuses or has a full backlog is closed at once.
//! - No timeout of its own: the broker owns idle and request timeouts
//!   (ADR-006 D7, D9), and the shim follows its close.
//! - A socket is polled only for what the relay waits for on it. A socket
//!   it waits for nothing on is left out of the set, because `poll`
//!   reports a hang-up whether asked or not and would wake the loop for
//!   it on every turn.
//!
//! The relay writes nothing to stdout or stderr: both are the program's.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use boneli_sys::init::{Events, PollFd, connect_unix, poll};

/// The most connections one forward relays at once.
pub const MAX_CONNECTIONS: usize = 64;

/// The bytes one direction of a connection holds.
pub const BUFFER: usize = 16 * 1024;

/// How often one connection is pumped in one step before the loop polls
/// again, so a busy pair cannot hold up the others and the signals.
const PUMP_ROUNDS: usize = 8;

/// The bytes on their way in one direction.
struct Buffer {
    data: Box<[u8; BUFFER]>,
    start: usize,
    end: usize,
}

impl Buffer {
    fn new() -> Buffer {
        Buffer {
            data: Box::new([0; BUFFER]),
            start: 0,
            end: 0,
        }
    }

    fn len(&self) -> usize {
        self.end - self.start
    }

    fn is_empty(&self) -> bool {
        self.start == self.end
    }

    fn has_room(&self) -> bool {
        self.len() < BUFFER
    }

    /// The free space at the end, after moving what is held to the front.
    fn space(&mut self) -> &mut [u8] {
        if self.start > 0 {
            self.data.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        &mut self.data[self.end..]
    }

    fn held(&self) -> &[u8] {
        &self.data[self.start..self.end]
    }

    fn consume(&mut self, n: usize) {
        self.start += n;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
    }
}

/// One direction: where it reads, what it holds, whether it has ended.
struct Direction {
    buffer: Buffer,
    /// The source's stream has ended.
    eof: bool,
    /// The destination got `shutdown(Write)`.
    shut: bool,
}

impl Direction {
    fn new() -> Direction {
        Direction {
            buffer: Buffer::new(),
            eof: false,
            shut: false,
        }
    }

    fn wants_read(&self) -> bool {
        !self.eof && self.buffer.has_room()
    }

    fn wants_write(&self) -> bool {
        !self.buffer.is_empty()
    }
}

/// A relayed connection.
struct Pair {
    client: TcpStream,
    broker: UnixStream,
    /// Client to broker.
    up: Direction,
    /// Broker to client.
    down: Direction,
}

/// What one pump of a pair came to.
enum Pumped {
    /// Bytes moved or a stream ended.
    Progress,
    /// Nothing could move.
    Idle,
    /// Close the pair: both directions have ended, or an error.
    Close,
}

/// Reads from `from` into `dir`, then writes what it holds to `to` and
/// shuts `to` down once `from` has ended and nothing is left.
fn pump_direction(
    from: &mut impl Read,
    to: &mut impl Write,
    shut_to: impl FnOnce() -> io::Result<()>,
    dir: &mut Direction,
    peak: &mut usize,
) -> Result<bool, ()> {
    let mut progress = false;
    if dir.wants_read() {
        match from.read(dir.buffer.space()) {
            Ok(0) => {
                dir.eof = true;
                progress = true;
            }
            Ok(n) => {
                dir.buffer.end += n;
                *peak = (*peak).max(dir.buffer.len());
                progress = true;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => progress = true,
            Err(_) => return Err(()),
        }
    }
    if dir.wants_write() {
        match to.write(dir.buffer.held()) {
            Ok(0) => return Err(()),
            Ok(n) => {
                dir.buffer.consume(n);
                progress = true;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => progress = true,
            Err(_) => return Err(()),
        }
    }
    if dir.eof && dir.buffer.is_empty() && !dir.shut {
        shut_to().map_err(|_| ())?;
        dir.shut = true;
        progress = true;
    }
    Ok(progress)
}

impl Pair {
    fn pump(&mut self, peak: &mut usize) -> Pumped {
        let mut any = false;
        for _ in 0..PUMP_ROUNDS {
            let broker = &self.broker;
            let up = pump_direction(
                &mut &self.client,
                &mut &self.broker,
                || broker.shutdown(Shutdown::Write),
                &mut self.up,
                peak,
            );
            let client = &self.client;
            let down = pump_direction(
                &mut &self.broker,
                &mut &self.client,
                || client.shutdown(Shutdown::Write),
                &mut self.down,
                peak,
            );
            let (Ok(up), Ok(down)) = (up, down) else {
                return Pumped::Close;
            };
            if self.up.shut && self.down.shut {
                return Pumped::Close;
            }
            if !(up || down) {
                break;
            }
            any = true;
        }
        if any { Pumped::Progress } else { Pumped::Idle }
    }

    fn events(&self) -> (Events, Events) {
        let mut client = Events::NONE;
        let mut broker = Events::NONE;
        if self.up.wants_read() {
            client = client.union(Events::READ);
        }
        if self.down.wants_write() {
            client = client.union(Events::WRITE);
        }
        if self.down.wants_read() {
            broker = broker.union(Events::READ);
        }
        if self.up.wants_write() {
            broker = broker.union(Events::WRITE);
        }
        (client, broker)
    }
}

/// One forward: its listener, its broker's socket and its connections.
struct Forward {
    listener: TcpListener,
    broker: PathBuf,
    pairs: Vec<Pair>,
}

/// What a poll entry belongs to.
#[derive(Clone, Copy)]
enum Slot {
    Extra,
    Listener(usize),
    Pair(usize, usize),
}

/// What one [`Relay::step`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stepped {
    /// The caller's descriptor is ready.
    pub extra_ready: bool,
    /// How many descriptors `poll` reported ready; 0 when it timed out.
    pub ready: usize,
}

/// The relay of every forward.
pub struct Relay {
    forwards: Vec<Forward>,
    /// Connections accepted, over the relay's life.
    accepted: u64,
    /// Times `poll` returned.
    wakeups: u64,
    /// The most bytes one direction of one connection held.
    peak: usize,
}

impl Relay {
    /// Binds a listener on `127.0.0.1:<port>` for each `(port, broker
    /// socket)`.
    pub fn bind(forwards: &[(u16, PathBuf)]) -> io::Result<Relay> {
        let mut listeners = Vec::new();
        for (port, broker) in forwards {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, *port))
                .map_err(|e| io::Error::new(e.kind(), format!("binding 127.0.0.1:{port}: {e}")))?;
            listeners.push((listener, broker.clone()));
        }
        Relay::new(listeners)
    }

    /// A relay over bound listeners.
    pub fn new(listeners: Vec<(TcpListener, PathBuf)>) -> io::Result<Relay> {
        let mut forwards = Vec::new();
        for (listener, broker) in listeners {
            listener.set_nonblocking(true)?;
            forwards.push(Forward {
                listener,
                broker,
                pairs: Vec::new(),
            });
        }
        Ok(Relay {
            forwards,
            accepted: 0,
            wakeups: 0,
            peak: 0,
        })
    }

    /// The connections being relayed now.
    pub fn connections(&self) -> usize {
        self.forwards.iter().map(|f| f.pairs.len()).sum()
    }

    /// Connections accepted so far.
    #[cfg(test)]
    pub(crate) fn accepted(&self) -> u64 {
        self.accepted
    }

    /// Times `poll` returned so far.
    #[cfg(test)]
    pub(crate) fn wakeups(&self) -> u64 {
        self.wakeups
    }

    /// The most bytes one direction of one connection held so far.
    #[cfg(test)]
    pub(crate) fn peak_buffered(&self) -> usize {
        self.peak
    }

    /// Waits up to `timeout` (`None`: no limit) for the listeners, the
    /// connections and `extra`, then accepts and relays what is ready.
    /// Whether `extra` became readable is returned; reading it is the
    /// caller's. An error of `poll` is the only error: the connection
    /// that fails is closed, the others go on.
    pub fn step(
        &mut self,
        extra: Option<BorrowedFd<'_>>,
        timeout: Option<Duration>,
    ) -> Result<Stepped, boneli_sys::Error> {
        let mut slots = Vec::new();
        let found: Vec<(Slot, Events)> = {
            let mut fds = Vec::new();
            if let Some(fd) = extra {
                fds.push(PollFd::new(fd, Events::READ));
                slots.push(Slot::Extra);
            }
            for (f, forward) in self.forwards.iter().enumerate() {
                if forward.pairs.len() < MAX_CONNECTIONS {
                    fds.push(PollFd::new(forward.listener.as_fd(), Events::READ));
                    slots.push(Slot::Listener(f));
                }
                for (p, pair) in forward.pairs.iter().enumerate() {
                    let (client, broker) = pair.events();
                    if !client.is_empty() {
                        fds.push(PollFd::new(pair.client.as_fd(), client));
                        slots.push(Slot::Pair(f, p));
                    }
                    if !broker.is_empty() {
                        fds.push(PollFd::new(pair.broker.as_fd(), broker));
                        slots.push(Slot::Pair(f, p));
                    }
                }
            }
            let ready = poll(&mut fds, timeout)?;
            self.wakeups += 1;
            if ready == 0 {
                return Ok(Stepped {
                    extra_ready: false,
                    ready: 0,
                });
            }
            slots
                .iter()
                .zip(fds.iter())
                .map(|(slot, fd)| (*slot, fd.found()))
                .filter(|(_, found)| !found.is_empty())
                .collect()
        };
        let ready = found.len();
        let mut extra_ready = false;
        // Pairs to pump, with whether a hang-up or an error came with them.
        let mut touched: Vec<(usize, usize, bool)> = Vec::new();
        let mut listeners = Vec::new();
        for (slot, events) in found {
            match slot {
                Slot::Extra => extra_ready = true,
                Slot::Listener(f) => listeners.push(f),
                Slot::Pair(f, p) => {
                    let hung = events.contains(Events::HANGUP) || events.contains(Events::ERROR);
                    match touched.iter_mut().find(|(tf, tp, _)| (*tf, *tp) == (f, p)) {
                        Some(entry) => entry.2 |= hung,
                        None => touched.push((f, p, hung)),
                    }
                }
            }
        }
        let mut closing: Vec<(usize, usize)> = Vec::new();
        for (f, p, hung) in touched {
            let pair = &mut self.forwards[f].pairs[p];
            match pair.pump(&mut self.peak) {
                Pumped::Progress => {}
                // A hang-up or an error that moves nothing would be
                // reported again on every turn.
                Pumped::Idle if hung => closing.push((f, p)),
                Pumped::Idle => {}
                Pumped::Close => closing.push((f, p)),
            }
        }
        // Highest index first, so the indices still to remove stay valid.
        closing.sort_unstable();
        for (f, p) in closing.into_iter().rev() {
            self.forwards[f].pairs.swap_remove(p);
        }
        for f in listeners {
            self.accept(f);
        }
        Ok(Stepped { extra_ready, ready })
    }

    /// Accepts on forward `f` until its backlog is empty or it is at its
    /// cap; each client is connected to the broker at once, or closed.
    fn accept(&mut self, f: usize) {
        let forward = &mut self.forwards[f];
        while forward.pairs.len() < MAX_CONNECTIONS {
            let client = match forward.listener.accept() {
                Ok((client, _)) => client,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                // WouldBlock: the backlog is empty. Anything else (EMFILE
                // cannot happen within the descriptor budget) is left for
                // the next turn.
                Err(_) => return,
            };
            self.accepted += 1;
            if client.set_nonblocking(true).is_err() {
                continue;
            }
            // The relay forwards what each side wrote as it came; the
            // endpoints chose their segments already.
            let _ = client.set_nodelay(true);
            // A refused broker, a full backlog or any other failure closes
            // the client at once: it sees the end of the stream.
            if let Ok(Some(broker)) = connect_unix(&forward.broker) {
                forward.pairs.push(Pair {
                    client,
                    broker,
                    up: Direction::new(),
                    down: Direction::new(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
