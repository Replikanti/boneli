// jest-junit fills its name templates with `String.replace`, so a title
// holding `$&` is written changed (ADR-077, D3).
describe("dollar", () => {
  test("costs $& more", () => {
    expect("$".length).toBe(1);
  });
});
