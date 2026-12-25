// Larger than the first file and smaller than the third: with no times
// yet, jest's own order is the largest file first.
require("./seen")(__filename);

describe("second", () => {
  test("reaches the app in its own process", async () => {
    const answer = await fetch(`${app.url}/second`);
    expect(await answer.json()).toEqual({ pid: process.pid, path: "/second" });
  });
});
