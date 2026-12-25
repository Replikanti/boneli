require("./seen")(__filename);

test("first reaches the app in its own process", async () => {
  const answer = await fetch(`${app.url}/first`);
  expect(await answer.json()).toEqual({ pid: process.pid, path: "/first" });
});
