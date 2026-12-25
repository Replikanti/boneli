// Closes the fixture's app (#292), with the faults of `faults.json`:
// `spin` and `hang` never come back, `closeMs` makes the close slow,
// `close` makes it fail, `keep` leaves the server open and `rejectMs`
// leaves a promise that is rejected that long after the close, with no
// one to handle it.
module.exports = async () => {
  const { faults, server } = globalThis.app;
  while (faults.spin);
  if (faults.hang) await new Promise(() => {});
  if (faults.closeMs) await new Promise((done) => setTimeout(done, faults.closeMs));
  if (faults.close) throw new Error("the app does not close");
  if (!faults.keep) {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  }
  if (faults.rejectMs) setTimeout(() => Promise.reject(new Error("late")), faults.rejectMs);
};
