// The largest of the three files, so that jest's own order, the largest
// file first when it has no times yet, is the reverse of the order of
// their paths, and a run in the order of the paths shows our sequencer.
require("./seen")(__filename);

describe("third", () => {
  test("reaches the app in its own process", async () => {
    const answer = await fetch(`${app.url}/third`);
    expect(await answer.json()).toEqual({ pid: process.pid, path: "/third" });
  });

  test("has a second case", () => {
    expect(typeof app.url).toBe("string");
  });
});
