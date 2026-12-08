//! The relay (ADR-050, D6): per forward a listener on `127.0.0.1:<port>`
//! and, where the pod's loopback has IPv6, one on `[::1]:<port>`, so a
//! client of `localhost:<port>` reaches the broker whichever address it
//! tries first; each accepted connection relayed to the broker's Unix socket, all in one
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
//! - A forward whose `accept` fails for a reason other than an empty
//!   backlog (`EMFILE`, `ENFILE`, `ENOMEM`, ...) stops polling its
//!   listeners for [`PAUSE`], or until a connection of the relay closes and
//!   frees descriptors, so a client that cannot be taken does not keep the
//!   loop spinning.
//! - No timeout of its own: the broker owns idle and request timeouts
//!   (ADR-006 D7, D9), and the shim follows its close.
//! - A socket is polled only for what the relay waits for on it. A socket
//!   it waits for nothing on is left out of the set, because `poll`
//!   reports a hang-up whether asked or not and would wake the loop for
//!   it on every turn.
//!
//! - With `--relay-output` the program's output streams are polled in the
//!   same call ([`crate::output`], ADR-062): one thread, as D6 asks.
//!
//! The relay of the forwards writes nothing to stdout or stderr: those are
//! the program's, or under `--relay-output` the output relay's.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use boneli_sys::init::{Events, PollFd, connect_unix, poll};

use crate::output::{Foreign, Output, Which};

/// The most connections one forward relays at once.
pub const MAX_CONNECTIONS: usize = 64;

/// The bytes one direction of a connection holds.
pub const BUFFER: usize = 16 * 1024;

/// How often one connection is pumped in one step before the loop polls
/// again, so a busy pair cannot hold up the others and the signals.
const PUMP_ROUNDS: usize = 8;

/// How long a forward's listeners rest after a failed `accept`: at most
/// ten tries a second while nothing frees a descriptor; a closing
/// connection ends the rest at once.
pub const PAUSE: Duration = Duration::from_millis(100);

/// `EADDRNOTAVAIL` and `EAFNOSUPPORT`: the pod's loopback has no `::1`.
const NO_IPV6: [i32; 2] = [99, 97];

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

/// One forward: its listeners, its broker's socket and its connections.
struct Forward {
    listeners: Vec<TcpListener>,
    broker: PathBuf,
    pairs: Vec<Pair>,
    /// Until when its listeners rest after a failed `accept`.
    paused_until: Option<Instant>,
}

impl Forward {
    /// Whether its listeners are polled now.
    fn listening(&self, now: Instant) -> bool {
        self.pairs.len() < MAX_CONNECTIONS && self.paused_until.is_none_or(|until| now >= until)
    }
}

/// What a poll entry belongs to.
#[derive(Clone, Copy)]
enum Slot {
    Extra,
    Listener(usize, usize),
    Pair(usize, usize),
    Output(Which),
}

/// What one [`Relay::step`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stepped {
    /// The caller's descriptor is ready.
    pub extra_ready: bool,
    /// How many descriptors `poll` reported ready; 0 when it timed out.
    pub ready: usize,
    /// A write on the program's stdout that is not the program's
    /// (ADR-062, D2); the output relay stopped at it.
    pub foreign: Option<Foreign>,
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
    /// An `accept` error to report in place of accepting (tests only).
    /// How long a forward rests after a failed `accept`: [`PAUSE`].
    pause: Duration,
    /// The program's output, under `--relay-output`.
    output: Option<Output>,
    #[cfg(test)]
    accept_fault: Option<i32>,
}

impl Relay {
    /// Binds a listener on `127.0.0.1:<port>` and, where loopback has
    /// `::1`, on `[::1]:<port>` for each `(port, broker socket)`. A port
    /// taken on either address is an error: a service of the pod on
    /// `[::1]:<port>` would otherwise take the clients of
    /// `localhost:<port>` that try IPv6 first. Port 0 (tests) binds one
    /// free port on both.
    pub fn bind(forwards: &[(u16, PathBuf)]) -> io::Result<Relay> {
        let mut listeners = Vec::new();
        let mut ipv6 = true;
        for (port, broker) in forwards {
            let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, *port))
                .map_err(|e| io::Error::new(e.kind(), format!("binding 127.0.0.1:{port}: {e}")))?;
            let port = v4.local_addr()?.port();
            let mut both = vec![v4];
            if ipv6 {
                match TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
                    Ok(v6) => both.push(v6),
                    Err(e) if e.raw_os_error().is_some_and(|n| NO_IPV6.contains(&n)) => {
                        ipv6 = false;
                    }
                    Err(e) => {
                        return Err(io::Error::new(
                            e.kind(),
                            format!("binding [::1]:{port}: {e}"),
                        ));
                    }
                }
            }
            listeners.push((both, broker.clone()));
        }
        Relay::new(listeners)
    }

    /// A relay over bound listeners, one or more per forward.
    pub fn new(listeners: Vec<(Vec<TcpListener>, PathBuf)>) -> io::Result<Relay> {
        let mut forwards = Vec::new();
        for (listeners, broker) in listeners {
            for listener in &listeners {
                listener.set_nonblocking(true)?;
            }
            forwards.push(Forward {
                listeners,
                broker,
                pairs: Vec::new(),
                paused_until: None,
            });
        }
        Ok(Relay {
            forwards,
            accepted: 0,
            wakeups: 0,
            peak: 0,
            pause: PAUSE,
            output: None,
            #[cfg(test)]
            accept_fault: None,
        })
    }

    /// Relays the program's output from now on (ADR-062, D1).
    pub fn set_output(&mut self, output: Output) {
        self.output = Some(output);
    }

    /// The program's output, when it is relayed.
    pub fn output_mut(&mut self) -> Option<&mut Output> {
        self.output.as_mut()
    }

    /// The ports and addresses listened on, per forward.
    #[cfg(test)]
    pub(crate) fn listening_on(&self) -> Vec<Vec<std::net::SocketAddr>> {
        self.forwards
            .iter()
            .map(|f| {
                f.listeners
                    .iter()
                    .filter_map(|l| l.local_addr().ok())
                    .collect()
            })
            .collect()
    }

    /// Makes every later `accept` fail with `errno` (`None`: accept again).
    #[cfg(test)]
    pub(crate) fn set_accept_fault(&mut self, errno: Option<i32>) {
        self.accept_fault = errno;
    }

    /// Sets how long a forward rests after a failed `accept`.
    #[cfg(test)]
    pub(crate) fn set_pause(&mut self, pause: Duration) {
        self.pause = pause;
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
    /// caller's. An error of `poll` is the only error of the forwards: the
    /// connection that fails is closed, the others go on. The output relay
    /// fails only where its own `poll` of a destination does.
    pub fn step(
        &mut self,
        extra: Option<BorrowedFd<'_>>,
        timeout: Option<Duration>,
    ) -> Result<Stepped, boneli_sys::Error> {
        let start = Instant::now();
        for forward in &mut self.forwards {
            if forward.paused_until.is_some_and(|until| start >= until) {
                forward.paused_until = None;
            }
        }
        let mut slots = Vec::new();
        let found: Vec<(Slot, Events)> = {
            let mut fds = Vec::new();
            if let Some(fd) = extra {
                fds.push(PollFd::new(fd, Events::READ));
                slots.push(Slot::Extra);
            }
            let now = start;
            // A resting forward wakes the loop when its rest ends.
            let mut wait = timeout;
            for (f, forward) in self.forwards.iter().enumerate() {
                if forward.listening(now) {
                    for (l, listener) in forward.listeners.iter().enumerate() {
                        fds.push(PollFd::new(listener.as_fd(), Events::READ));
                        slots.push(Slot::Listener(f, l));
                    }
                } else if forward.pairs.len() < MAX_CONNECTIONS
                    && let Some(until) = forward.paused_until
                {
                    let left = until.saturating_duration_since(now);
                    wait = Some(wait.map_or(left, |w| w.min(left)));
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
            if let Some(output) = &self.output {
                for (which, fd, events) in output.wanted() {
                    fds.push(PollFd::new(fd, events));
                    slots.push(Slot::Output(which));
                }
            }
            let ready = poll(&mut fds, wait)?;
            self.wakeups += 1;
            if ready == 0 {
                return Ok(Stepped {
                    extra_ready: false,
                    ready: 0,
                    foreign: None,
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
        let mut streams: Vec<Which> = Vec::new();
        for (slot, events) in found {
            match slot {
                Slot::Extra => extra_ready = true,
                Slot::Listener(f, l) => listeners.push((f, l)),
                Slot::Output(which) => {
                    if !streams.contains(&which) {
                        streams.push(which);
                    }
                }
                Slot::Pair(f, p) => {
                    let hung = events.contains(Events::HANGUP) || events.contains(Events::ERROR);
                    match touched.iter_mut().find(|(tf, tp, _)| (*tf, *tp) == (f, p)) {
                        Some(entry) => entry.2 |= hung,
                        None => touched.push((f, p, hung)),
                    }
                }
            }
        }
        let mut foreign = None;
        if let Some(output) = &mut self.output {
            for which in streams {
                foreign = output.pump(which)?;
                if foreign.is_some() {
                    break;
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
        if !closing.is_empty() {
            // Descriptors are free again: every resting forward may try.
            for forward in &mut self.forwards {
                forward.paused_until = None;
            }
        }
        for (f, p) in closing.into_iter().rev() {
            self.forwards[f].pairs.swap_remove(p);
        }
        for (f, l) in listeners {
            self.accept(f, l);
        }
        Ok(Stepped {
            extra_ready,
            ready,
            foreign,
        })
    }

    /// Accepts on listener `l` of forward `f` until its backlog is empty or
    /// the forward is at its cap; each client is connected to the broker
    /// at once, or closed.
    fn accept(&mut self, f: usize, l: usize) {
        #[cfg(test)]
        let fault = self.accept_fault;
        let pause = self.pause;
        let forward = &mut self.forwards[f];
        while forward.pairs.len() < MAX_CONNECTIONS && forward.paused_until.is_none() {
            #[cfg(test)]
            let taken = match fault {
                Some(errno) => Err(io::Error::from_raw_os_error(errno)),
                None => forward.listeners[l].accept(),
            };
            #[cfg(not(test))]
            let taken = forward.listeners[l].accept();
            let client = match taken {
                Ok((client, _)) => client,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                // The backlog is empty.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                // EMFILE (a process of the exec may lower the shim's
                // limit), ENFILE, ENOMEM, ENOBUFS: the client stays in the
                // backlog and the listener stays readable, so polling it
                // again at once would spin. The forward rests.
                Err(_) => {
                    forward.paused_until = Some(Instant::now() + pause);
                    return;
                }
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
