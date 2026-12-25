/**
 * Strict JSON Schema definitions passed to Ollama's `format` parameter so local 7B/14B models
 * emit grammar-constrained, structurally valid JSON without dropped fields or type drift.
 */

/**
 * JSON Schema for single-file validation and surgical hunk/full-file patch proposals.
 */
export const PATCH_PROPOSAL_JSON_SCHEMA: Readonly<Record<string, unknown>> = {
  type: 'object',
  required: ['summary', 'issues', 'hunks', 'patchedCode'],
  additionalProperties: false,
  properties: {
    summary: { type: 'string' },
    issues: {
      type: 'array',
      items: {
        type: 'object',
        required: ['severity', 'line', 'category', 'message'],
        additionalProperties: false,
        properties: {
          severity: { type: 'string', enum: ['error', 'warning', 'info'] },
          line: { type: 'integer', minimum: 1 },
          category: { type: 'string' },
          message: { type: 'string' },
        },
      },
    },
    hunks: {
      type: 'array',
      items: {
        type: 'object',
        required: ['search', 'replace'],
        additionalProperties: false,
        properties: {
          search: { type: 'string' },
          replace: { type: 'string' },
          startLine: { type: 'integer', minimum: 1 },
        },
      },
    },
    patchedCode: { type: 'string' },
  },
};

/**
 * JSON Schema for coordinated multi-file atomic patch proposals across frontend/backend files.
 */
export const MULTI_FILE_PATCH_JSON_SCHEMA: Readonly<Record<string, unknown>> = {
  type: 'object',
  required: ['summary', 'patches'],
  additionalProperties: false,
  properties: {
    summary: { type: 'string' },
    patches: {
      type: 'array',
      items: {
        type: 'object',
        required: ['relativePath', 'hunks'],
        additionalProperties: false,
        properties: {
          relativePath: { type: 'string' },
          summary: { type: 'string' },
          hunks: {
            type: 'array',
            items: {
              type: 'object',
              required: ['search', 'replace'],
              additionalProperties: false,
              properties: {
                search: { type: 'string' },
                replace: { type: 'string' },
                startLine: { type: 'integer', minimum: 1 },
              },
            },
          },
        },
      },
    },
  },
};
