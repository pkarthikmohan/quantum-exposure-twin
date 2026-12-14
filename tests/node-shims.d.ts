declare module 'node:test' {
  const test: {
    (name: string, fn: () => void | Promise<void>): void;
  };
  export default test;
}

declare module 'node:assert/strict' {
  const assert: {
    ok(value: unknown, message?: string): asserts value;
    equal<T>(actual: T, expected: T, message?: string): void;
    deepEqual<T>(actual: T, expected: T, message?: string): void;
    throws(fn: () => unknown, message?: string): void;
  };
  export default assert;
}
