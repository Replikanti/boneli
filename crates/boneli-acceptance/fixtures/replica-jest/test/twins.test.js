// Two names that differ only in case: jest's `-t` matches without case,
// so a single selection of either runs both (ADR-077, D3).
describe("twins", () => {
  test("Adds", () => {
    expect(1 + 1).toBe(2);
  });

  test("adds", () => {
    expect(2 + 2).toBe(4);
  });
});
