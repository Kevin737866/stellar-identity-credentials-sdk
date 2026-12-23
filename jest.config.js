/**
 * Jest configuration for the @stellar-identity/sdk and CLI TypeScript sources.
 * Uses ts-jest so .ts files in sdk/src and cli can be imported directly in tests.
 */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  testMatch: [
    '<rootDir>/sdk/src/__tests__/**/*.test.ts',
    '<rootDir>/cli/__tests__/**/*.test.ts',
  ],
  moduleFileExtensions: ['ts', 'js', 'json'],
  transform: {
    '^.+\\.ts$': [
      'ts-jest',
      { tsconfig: { esModuleInterop: true, target: 'ES2020', module: 'commonjs' } },
    ],
  },
  // Network-dependent suites are opt-in; they need a funded testnet account.
  testPathIgnorePatterns: ['<rootDir>/sdk/src/__tests__/integration'],
  collectCoverageFrom: [
    'sdk/src/**/*.ts',
    '!sdk/src/**/*.d.ts',
    '!sdk/src/__tests__/**',
  ],
  // json-summary is required by scripts/check-sdk-coverage.py in quality.yml.
  coverageReporters: ['clover', 'json', 'json-summary', 'lcov', 'text'],
  // Thresholds are set from the measured baseline (not an aspirational target).
  // Protected modules carry explicit per-module minimums so a regression in any
  // of them fails `jest --coverage` (and therefore CI).
  coverageThreshold: {
    global: { branches: 44, functions: 47, lines: 59, statements: 58 },
    './sdk/src/zkProofs.ts': { branches: 20, functions: 32, lines: 30, statements: 29 },
    './sdk/src/credentialClient.ts': { branches: 55, functions: 66, lines: 75, statements: 73 },
    './sdk/src/didClient.ts': { branches: 53, functions: 72, lines: 76, statements: 76 },
    './sdk/src/compliance.ts': { branches: 35, functions: 39, lines: 38, statements: 37 },
    './sdk/src/errors.ts': { branches: 58, functions: 76, lines: 82, statements: 82 },
    './sdk/src/retry.ts': { branches: 85, functions: 88, lines: 96, statements: 96 },
    './sdk/src/cacheBackend.ts': { branches: 15, functions: 6, lines: 9, statements: 9 },
  },
};
