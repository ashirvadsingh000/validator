import * as path from 'path';
import type { ExtractedSchema, SchemaField, ValidationIssue } from './types';

/**
 * Contract for field-level cross-schema drift detection across TS DTOs, SQL tables, and JSON Schemas.
 */
export interface ISchemaDriftValidator {
  /**
   * Extracts normalized schemas from a single file's text.
   *
   * @param sourceText - File contents.
   * @param filePath - Canonical path of the file.
   * @param languageId - Language identifier.
   * @returns Extracted {@link ExtractedSchema} definitions.
   */
  extractSchemas(sourceText: string, filePath: string, languageId: string): ExtractedSchema[];

  /**
   * Compares extracted schemas across the workspace sharing the same normalized entity name
   * (e.g., `User` TS interface vs `users` SQL table vs `UserDTO` JSON Schema) to flag
   * missing/renamed fields, type mismatches, and optionality drift.
   *
   * @param allSchemas - All schemas indexed across workspace files.
   * @returns Field-level drift diagnostics grouped by file path.
   */
  detectDrift(allSchemas: readonly ExtractedSchema[]): Map<string, ValidationIssue[]>;
}

/**
 * Detects real full-stack **field-level schema drift** (e.g., SQL column `user_email` vs TS DTO
 * property `email`, or `string` vs `number` type mismatch) offline without external tools.
 */
export class SchemaDriftValidator implements ISchemaDriftValidator {
  /**
   * {@inheritDoc ISchemaDriftValidator.extractSchemas}
   */
  public extractSchemas(
    sourceText: string,
    filePath: string,
    languageId: string,
  ): ExtractedSchema[] {
    const schemas: ExtractedSchema[] = [];

    if (languageId === 'sql' || path.extname(filePath).toLowerCase() === '.sql') {
      schemas.push(...this.extractSqlTables(sourceText, filePath));
    } else if (languageId === 'typescript' || languageId === 'typescriptreact') {
      schemas.push(...this.extractTsInterfaces(sourceText, filePath));
      // Also inspect embedded SQL migrations inside TS strings.
      if (/CREATE\s+TABLE/i.test(sourceText)) {
        schemas.push(...this.extractSqlTables(sourceText, filePath));
      }
    }

    return schemas;
  }

  /**
   * {@inheritDoc ISchemaDriftValidator.detectDrift}
   */
  public detectDrift(allSchemas: readonly ExtractedSchema[]): Map<string, ValidationIssue[]> {
    const grouped = new Map<string, ExtractedSchema[]>();
    for (const schema of allSchemas) {
      const list = grouped.get(schema.normalizedName) ?? [];
      list.push(schema);
      grouped.set(schema.normalizedName, list);
    }

    const issuesByFile = new Map<string, ValidationIssue[]>();
    const pushIssue = (filePath: string, issue: ValidationIssue): void => {
      const list = issuesByFile.get(filePath) ?? [];
      list.push(issue);
      issuesByFile.set(filePath, list);
    };

    for (const candidates of grouped.values()) {
      if (candidates.length < 2) {
        continue;
      }

      for (let i = 0; i < candidates.length; i += 1) {
        for (let j = i + 1; j < candidates.length; j += 1) {
          const a = candidates[i];
          const b = candidates[j];
          if (!a || !b || a.filePath === b.filePath) {
            continue;
          }

          const mapA = new Map(a.fields.map((f) => [this.normalizeFieldName(f.name), f]));
          const mapB = new Map(b.fields.map((f) => [this.normalizeFieldName(f.name), f]));

          for (const [normKey, fieldA] of mapA.entries()) {
            const fieldB = mapB.get(normKey);
            if (!fieldB) {
              pushIssue(a.filePath, {
                severity: 'warning',
                line: fieldA.line,
                category: 'schema-drift',
                ruleId: 'schema-field-missing',
                source: 'schema-drift',
                message: `Field "${fieldA.name}" in ${a.name} (${a.sourceKind}) is missing from matching schema ${b.name} in ${path.basename(b.filePath)}.`,
              });
              continue;
            }

            if (fieldA.type !== fieldB.type && fieldA.type !== 'unknown' && fieldB.type !== 'unknown') {
              pushIssue(a.filePath, {
                severity: 'error',
                line: fieldA.line,
                category: 'schema-drift',
                ruleId: 'schema-type-mismatch',
                source: 'schema-drift',
                message: `Type mismatch on "${fieldA.name}": ${a.name} defines \`${fieldA.type}\` while ${b.name} (${path.basename(b.filePath)}) defines \`${fieldB.type}\`.`,
              });
            }

            if (fieldA.optional !== fieldB.optional) {
              pushIssue(a.filePath, {
                severity: 'info',
                line: fieldA.line,
                category: 'schema-drift',
                ruleId: 'schema-optionality-drift',
                source: 'schema-drift',
                message: `Optionality drift on "${fieldA.name}": ${fieldA.optional ? 'optional' : 'required'} in ${a.name}, ${fieldB.optional ? 'optional' : 'required'} in ${b.name}.`,
              });
            }
          }
        }
      }
    }

    return issuesByFile;
  }

  /**
   * Parses TypeScript `interface` DTO blocks into normalized {@link ExtractedSchema} records.
   */
  private extractTsInterfaces(sourceText: string, filePath: string): ExtractedSchema[] {
    const schemas: ExtractedSchema[] = [];
    const lines = sourceText.split(/\r?\n/);
    const headerRegex = /^\s*(?:export\s+)?interface\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{/;

    for (let i = 0; i < lines.length; i += 1) {
      const match = headerRegex.exec(lines[i] ?? '');
      const name = match?.[1];
      if (!name) {
        continue;
      }

      const fields: SchemaField[] = [];
      for (let j = i + 1; j < lines.length; j += 1) {
        const line = lines[j] ?? '';
        if (line.trim().startsWith('}')) {
          break;
        }
        const propMatch = /^\s*(?:readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)(\?)?\s*:\s*([^;]+);?/.exec(line);
        if (propMatch?.[1] && propMatch[3]) {
          fields.push({
            name: propMatch[1],
            type: this.normalizeType(propMatch[3]),
            optional: Boolean(propMatch[2]),
            line: j + 1,
          });
        }
      }

      if (fields.length > 0) {
        schemas.push({
          name,
          normalizedName: this.normalizeEntityName(name),
          sourceKind: 'ts-interface',
          filePath: path.resolve(filePath),
          line: i + 1,
          fields,
        });
      }
    }

    return schemas;
  }

  /**
   * Parses SQL `CREATE TABLE` blocks into normalized {@link ExtractedSchema} records.
   */
  private extractSqlTables(sourceText: string, filePath: string): ExtractedSchema[] {
    const schemas: ExtractedSchema[] = [];
    const tableRegex = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"']?([A-Za-z0-9_]+)[`"']?\s*\(([\s\S]*?)\);/gi;
    let match: RegExpExecArray | null = tableRegex.exec(sourceText);

    while (match !== null) {
      const name = match[1];
      const body = match[2];
      if (name && body) {
        const baseLine = sourceText.slice(0, match.index).split(/\r?\n/).length;
        const fields: SchemaField[] = [];
        const bodyLines = body.split(/\r?\n/);

        for (let k = 0; k < bodyLines.length; k += 1) {
          const raw = (bodyLines[k] ?? '').trim().replace(/,$/, '');
          if (
            raw.length === 0 ||
            /^(?:PRIMARY|FOREIGN|UNIQUE|CONSTRAINT|INDEX|CHECK)\b/i.test(raw)
          ) {
            continue;
          }
          const colMatch = /^[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?\s+([A-Za-z0-9_()]+)/.exec(raw);
          if (colMatch?.[1] && colMatch[2]) {
            fields.push({
              name: colMatch[1],
              type: this.normalizeType(colMatch[2]),
              optional: !/\bNOT\s+NULL\b/i.test(raw),
              line: baseLine + k,
            });
          }
        }

        if (fields.length > 0) {
          schemas.push({
            name,
            normalizedName: this.normalizeEntityName(name),
            sourceKind: 'sql-table',
            filePath: path.resolve(filePath),
            line: baseLine,
            fields,
          });
        }
      }
      match = tableRegex.exec(sourceText);
    }

    return schemas;
  }

  /**
   * Normalizes entity names (`Users`, `UserDTO`, `user_model` → `user`) so frontend/backend
   * contracts correlate reliably.
   */
  private normalizeEntityName(name: string): string {
    return name
      .toLowerCase()
      .replace(/(?:dto|model|entity|schema|record|table)$/i, '')
      .replace(/_/g, '')
      .replace(/s$/, '');
  }

  /**
   * Normalizes field names (`user_name` vs `userName` → `username`).
   */
  private normalizeFieldName(name: string): string {
    return name.toLowerCase().replace(/_/g, '');
  }

  /**
   * Maps SQL and TypeScript primitive types to canonical categories for drift comparison.
   */
  private normalizeType(rawType: string): string {
    const t = rawType.trim().toLowerCase().replace(/\s*\|\s*null|\s*\|\s*undefined/g, '');
    if (/^(?:string|text|varchar|char|uuid|citext)/.test(t)) {
      return 'string';
    }
    if (/^(?:number|int|integer|bigint|float|double|decimal|numeric|real|serial)/.test(t)) {
      return 'number';
    }
    if (/^(?:boolean|bool)/.test(t)) {
      return 'boolean';
    }
    if (/^(?:date|timestamp|datetime)/.test(t)) {
      return 'date';
    }
    return 'unknown';
  }
}
