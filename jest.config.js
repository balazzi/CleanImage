// Jest-compatible configuration (note: `npm test` runs CleanImage's zero-dependency native TS test runner)
export default {
  testEnvironment: 'node',
  extensionsToTreatAsEsm: ['.ts'],
  testMatch: ['**/tests/**/*.test.ts'],
  verbose: true,
  collectCoverageFrom: [
    'core/**/*.ts',
    'pqc/**/*.ts',
    'cryptographic/**/*.ts',
    'quantum/**/*.ts',
    'security/**/*.ts',
    'services/**/*.ts',
    'orchestration/**/*.ts',
    'providers/**/*.ts',
  ],
};
