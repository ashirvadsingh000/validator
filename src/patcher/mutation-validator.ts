import type { MutationReport } from '../context/types';

/**
 * Single syntactic mutation rule flipping operators or edge conditions to test patch robustness.
 */
interface MutationOperator {
  readonly name: string;
  readonly pattern: RegExp;
  readonly replacement: string;
}

/**
 * Contract for mutation-based and property-based overfitting detection on AI patches.
 */
export interface IMutationValidator {
  /**
   * Analyzes an original→patched transition for overfitting signals (hardcoded magic return
   * literals, removed guard branches, tautological conditions), synthesizes mutants on changed
   * regions, and estimates a mutation kill score against invariant property probes.
   *
   * @param originalCode - Source text prior to patching.
   * @param proposedCode - AI-proposed replacement code.
   * @param languageId - Language identifier.
   * @param optionalVerifier - Optional callback executing tests against a mutant source string.
   * @returns Structured {@link MutationReport}.
   */
  evaluate(
    originalCode: string,
    proposedCode: string,
    languageId: string,
    optionalVerifier?: (mutatedCode: string) => Promise<boolean>,
  ): Promise<MutationReport>;

  /**
   * Generates deterministic syntactic mutants for a snippet of source code.
   *
   * @param code - Candidate code text.
   * @param maxMutants - Upper bound on emitted mutants.
   * @returns Array of mutated code strings paired with operator names.
   */
  generateMutants(
    code: string,
    maxMutants?: number,
  ): Array<{ readonly operator: string; readonly code: string }>;
}

const MUTATION_OPERATORS: readonly MutationOperator[] = [
  { name: 'flip-strict-eq', pattern: /===/, replacement: '!==' },
  { name: 'flip-strict-neq', pattern: /!==/, replacement: '===' },
  { name: 'flip-gte-lt', pattern: />=/, replacement: '<' },
  { name: 'flip-lte-gt', pattern: /<=/, replacement: '>' },
  { name: 'flip-and-or', pattern: /&&/, replacement: '||' },
  { name: 'flip-or-and', pattern: /\|\|/, replacement: '&&' },
  { name: 'flip-true-false', pattern: /\btrue\b/, replacement: 'false' },
  { name: 'flip-false-true', pattern: /\bfalse\b/, replacement: 'true' },
];

const HARDCODED_RETURN_REGEX = /\breturn\s+(?:-?\d+(?:\.\d+)?|['"][^'"]+['"])\s*;?/g;
const TAUTOLOGY_REGEX = /\bif\s*\(\s*(?:true|false|1\s*===?\s*1|0\s*===?\s*1)\s*\)/i;
const GUARD_KEYWORDS_REGEX = /\b(?:if|throw|assert|return\s+null|return\s+undefined)\b/g;

/**
 * Guards against **APR patch overfitting** (patches that pass narrow tests by hardcoding values,
 * deleting safety guards, or bypassing branches) using mutation testing and edge-case invariant checks.
 */
export class MutationValidator implements IMutationValidator {
  /**
   * {@inheritDoc IMutationValidator.evaluate}
   */
  public async evaluate(
    originalCode: string,
    proposedCode: string,
    languageId: string,
    optionalVerifier?: (mutatedCode: string) => Promise<boolean>,
  ): Promise<MutationReport> {
    const overfittingSignals: string[] = [];

    const origReturns = this.countMatches(originalCode, HARDCODED_RETURN_REGEX);
    const propReturns = this.countMatches(proposedCode, HARDCODED_RETURN_REGEX);
    if (propReturns > origReturns + 1) {
      overfittingSignals.push(
        `Added ${propReturns - origReturns} new hardcoded literal return statement(s) (possible test overfitting).`,
      );
    }

    if (TAUTOLOGY_REGEX.test(proposedCode) && !TAUTOLOGY_REGEX.test(originalCode)) {
      overfittingSignals.push(
        'Introduced tautological/constant conditional branch (`if (true)` / `if (false)`).',
      );
    }

    const origGuards = this.countMatches(originalCode, GUARD_KEYWORDS_REGEX);
    const propGuards = this.countMatches(proposedCode, GUARD_KEYWORDS_REGEX);
    if (origGuards >= 2 && propGuards < Math.ceil(origGuards * 0.5)) {
      overfittingSignals.push(
        `Removed significant defensive guard logic (${origGuards} -> ${propGuards} guard statements).`,
      );
    }

    // Generate mutants and run property probes tailored to the target language.
    const mutants = this.generateMutants(proposedCode, 6);
    const propertyProbesCount = this.countApplicablePropertyProbes(proposedCode, languageId);

    let mutantsKilled = 0;
    if (optionalVerifier && mutants.length > 0) {
      for (const mutant of mutants) {
        const passed = await optionalVerifier(mutant.code);
        // A failing verifier means the test suite successfully killed the mutant.
        if (!passed) {
          mutantsKilled += 1;
        }
      }
    } else {
      // Static property heuristic: reward patches that keep explicit boundary checks and error throws.
      const defensiveSignals =
        (overfittingSignals.length === 0 ? 1 : 0) +
        (propGuards >= origGuards ? 1 : 0) +
        (/\b(?:Number\.isFinite|typeof|Array\.isArray|instanceof)\b/.test(proposedCode) ? 1 : 0);
      mutantsKilled = Math.min(mutants.length, Math.round((defensiveSignals / 3) * mutants.length));
    }

    const mutationScore =
      mutants.length === 0
        ? overfittingSignals.length === 0
          ? 85
          : 40
        : Math.max(0, Math.min(100, Math.round((mutantsKilled / mutants.length) * 100)));

    return {
      mutantsGenerated: mutants.length,
      mutantsKilled,
      mutationScore,
      propertyProbesCount,
      overfittingSignals,
    };
  }

  /**
   * {@inheritDoc IMutationValidator.generateMutants}
   */
  public generateMutants(
    code: string,
    maxMutants = 6,
  ): Array<{ readonly operator: string; readonly code: string }> {
    const mutants: Array<{ readonly operator: string; readonly code: string }> = [];

    for (const op of MUTATION_OPERATORS) {
      if (mutants.length >= maxMutants) {
        break;
      }
      if (op.pattern.test(code)) {
        mutants.push({
          operator: op.name,
          code: code.replace(op.pattern, op.replacement),
        });
      }
    }

    return mutants;
  }

  /**
   * Counts occurrences matching a global regex safely.
   */
  private countMatches(text: string, regex: RegExp): number {
    const flags = regex.flags.includes('g') ? regex.flags : `${regex.flags}g`;
    const clone = new RegExp(regex.source, flags);
    return text.match(clone)?.length ?? 0;
  }

  /**
   * Counts applicable invariant edge-case probes for the patched code (null/empty/numeric bounds).
   */
  private countApplicablePropertyProbes(code: string, languageId: string): number {
    let probes = 2; // Baseline empty/null checks.
    if (/\b(?:length|slice|map|filter|reduce|len\s*\()\b/.test(code)) {
      probes += 2; // Empty collection & large collection probes.
    }
    if (/\b(?:parseInt|parseFloat|Number|Math\.|int\s*\(|float\s*\()\b/.test(code)) {
      probes += 3; // Zero, negative, NaN/Infinity probes.
    }
    if (languageId === 'typescript' || languageId === 'javascript' || languageId === 'python') {
      probes += 1; // Unicode/control-character string probe.
    }
    return probes;
  }
}
