import * as fs from 'fs';
import * as path from 'path';
import { ValidatorError, ValidatorErrorCode } from './errors';

/**
 * Hostnames permitted for local LLM inference under the zero-telemetry guarantee.
 */
const ALLOWED_LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  '127.0.0.1',
  'localhost',
  '::1',
  '[::1]',
]);

/**
 * Validates that a target file path is free of null bytes, resolves cleanly within one of the
 * allowed root directories, and does not escape via symbolic links.
 *
 * @param candidatePath - Raw relative or absolute path supplied by a caller or LLM patch.
 * @param allowedRoot - Canonical directory that must strictly contain the resolved path.
 * @returns Canonical absolute path guaranteed to reside inside `allowedRoot`.
 * @throws {ValidatorError} With code `PATH_TRAVERSAL` if the path escapes `allowedRoot` or is malformed.
 */
export function sanitizeWorkspacePath(candidatePath: string, allowedRoot: string): string {
  if (candidatePath.trim().length === 0) {
    throw new ValidatorError(
      ValidatorErrorCode.PATH_TRAVERSAL,
      'Refusing to access an empty file path.',
    );
  }

  // Null bytes can truncate paths inside native OS filesystem calls.
  if (candidatePath.includes('\0') || allowedRoot.includes('\0')) {
    throw new ValidatorError(
      ValidatorErrorCode.PATH_TRAVERSAL,
      'Refusing to access a path containing null bytes.',
    );
  }

  const normalizedRoot = path.resolve(allowedRoot);
  const resolvedCandidate = path.isAbsolute(candidatePath)
    ? path.resolve(candidatePath)
    : path.resolve(normalizedRoot, candidatePath);

  assertPathWithinRoot(resolvedCandidate, normalizedRoot, candidatePath);

  // If the file (or its parent directory) already exists, verify its realpath to block symlink escapes.
  const realRoot = resolveRealPathIfExists(normalizedRoot);
  const realTarget = resolveRealPathWithFallback(resolvedCandidate);
  assertPathWithinRoot(realTarget, realRoot, candidatePath);

  return resolvedCandidate;
}

/**
 * Validates that a candidate path resides strictly inside one of several allowed workspace roots.
 *
 * @param candidatePath - File path to validate.
 * @param allowedRoots - List of permitted workspace root directories.
 * @returns The validated absolute path and the matching root directory.
 * @throws {ValidatorError} With code `PATH_TRAVERSAL` if no allowed root contains the path.
 */
export function sanitizeAgainstRoots(
  candidatePath: string,
  allowedRoots: readonly string[],
): { readonly resolvedPath: string; readonly rootPath: string } {
  for (const root of allowedRoots) {
    try {
      const resolvedPath = sanitizeWorkspacePath(candidatePath, root);
      return { resolvedPath, rootPath: path.resolve(root) };
    } catch (error: unknown) {
      if (error instanceof ValidatorError && error.code === ValidatorErrorCode.PATH_TRAVERSAL) {
        continue;
      }
      throw error;
    }
  }

  throw new ValidatorError(
    ValidatorErrorCode.PATH_TRAVERSAL,
    'Access denied: target path is outside all open workspace roots.',
    { candidatePath },
  );
}

/**
 * Validates that an HTTP endpoint URL strictly targets the local loopback interface.
 * Enforces the privacy policy's zero-telemetry, local-first guarantee before any socket is opened.
 *
 * @param rawEndpoint - Configured URL string (e.g., `http://127.0.0.1:11434`).
 * @returns Parsed {@link URL} instance guaranteed to reference a loopback address over HTTP/HTTPS.
 * @throws {ValidatorError} With code `NON_LOCAL_ENDPOINT` or `CONFIG_INVALID` if validation fails.
 */
export function assertLocalEndpoint(rawEndpoint: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawEndpoint.trim());
  } catch (error: unknown) {
    throw new ValidatorError(
      ValidatorErrorCode.CONFIG_INVALID,
      `Invalid local endpoint URL: ${rawEndpoint}`,
      { rawEndpoint },
      error,
    );
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new ValidatorError(
      ValidatorErrorCode.NON_LOCAL_ENDPOINT,
      `Unsupported protocol "${parsed.protocol}" for local inference endpoint.`,
      { protocol: parsed.protocol },
    );
  }

  const normalizedHost = parsed.hostname.toLowerCase();
  if (!ALLOWED_LOOPBACK_HOSTS.has(normalizedHost)) {
    throw new ValidatorError(
      ValidatorErrorCode.NON_LOCAL_ENDPOINT,
      `Blocked non-local endpoint host "${parsed.hostname}". Only localhost/127.0.0.1/::1 are permitted.`,
      { host: parsed.hostname },
    );
  }

  // Strip embedded credentials to avoid accidental leakage in logs.
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new ValidatorError(
      ValidatorErrorCode.CONFIG_INVALID,
      'Local inference endpoint URL must not include embedded credentials.',
    );
  }

  return parsed;
}

/**
 * Checks whether `resolvedTarget` is inside `resolvedRoot` using platform-aware relative paths.
 * Using `path.relative` avoids prefix collision bugs such as `/workspace-evil` matching `/workspace`.
 *
 * @param resolvedTarget - Canonical target path.
 * @param resolvedRoot - Canonical root directory.
 * @param originalInput - Original path string included for error context.
 * @throws {ValidatorError} With code `PATH_TRAVERSAL` if `resolvedTarget` escapes `resolvedRoot`.
 */
function assertPathWithinRoot(
  resolvedTarget: string,
  resolvedRoot: string,
  originalInput: string,
): void {
  const relative = path.relative(resolvedRoot, resolvedTarget);
  const escapesRoot =
    relative.startsWith('..') ||
    path.isAbsolute(relative);

  if (escapesRoot) {
    throw new ValidatorError(
      ValidatorErrorCode.PATH_TRAVERSAL,
      'Directory traversal attempt blocked: target path escapes allowed root.',
      { originalInput, allowedRoot: resolvedRoot },
    );
  }
}

/**
 * Returns `fs.realpathSync(target)` if it exists; otherwise returns `path.resolve(target)`.
 *
 * @param target - Path to canonicalize.
 * @returns Real canonical path when resolvable.
 */
function resolveRealPathIfExists(target: string): string {
  try {
    return fs.realpathSync(target);
  } catch {
    return path.resolve(target);
  }
}

/**
 * Resolves the realpath of the deepest existing ancestor of a path so new files inside
 * symlinked directories are still checked accurately against workspace boundaries.
 *
 * @param target - Absolute candidate path that may not exist yet on disk.
 * @returns Reconstructed real path using existing ancestors.
 */
function resolveRealPathWithFallback(target: string): string {
  let current = path.resolve(target);
  const missingSegments: string[] = [];

  while (!fs.existsSync(current)) {
    const parent = path.dirname(current);
    if (parent === current) {
      return path.resolve(target);
    }
    missingSegments.unshift(path.basename(current));
    current = parent;
  }

  const realAncestor = resolveRealPathIfExists(current);
  return path.join(realAncestor, ...missingSegments);
}
