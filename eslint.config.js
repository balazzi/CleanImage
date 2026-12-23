// Zero-dependency flat ESLint security & code-quality configuration for CleanImage
export default [
  {
    ignores: ['dist/**', 'node_modules/**', 'public/assets/**'],
  },
  {
    files: ['**/*.ts', '**/*.js'],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: 'module',
    },
    rules: {
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
      'no-with': 'error',
      'no-var': 'error',
      'prefer-const': 'error',
      'eqeqeq': ['error', 'always'],
      'no-restricted-properties': [
        'error',
        {
          property: 'innerHTML',
          message: 'Use textContent or programmatic DOM creation to prevent XSS.',
        },
        {
          property: 'outerHTML',
          message: 'Avoid dangerous HTML sinks.',
        },
      ],
    },
  },
];
