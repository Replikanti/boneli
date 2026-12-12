// The names jest-junit writes (ADR-077, D3): describes three deep, two
// top-level tests, an `it.each` of three rows, a name with XML's special
// characters and one skipped case.
describe("outer", () => {
  describe("middle", () => {
    describe("inner", () => {
      test("deepest case", () => {
        expect(1 + 1).toBe(2);
      });
    });

    test("middle case", () => {
      expect([1, 2]).toHaveLength(2);
    });
  });

  it.each([1, 2, 3])("row %i", (n) => {
    expect(n).toBeGreaterThan(0);
  });

  test("keeps & < \" ' in its name", () => {
    expect("a&b").toContain("&");
  });

  test.skip("skipped one", () => {
    expect(true).toBe(false);
  });
});

test("top level first", () => {
  expect(typeof describe).toBe("function");
});

test("top level second", () => {
  expect(Number("2")).toBe(2);
});
