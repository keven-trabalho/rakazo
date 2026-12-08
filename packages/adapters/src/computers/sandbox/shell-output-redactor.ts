import {
  createStreamingRedactor,
  REDACTED_MARKER,
  redactedRanges,
  redactSecrets,
} from "@rakazo/core";
import { BoundedCommandOutput, COMMAND_OUTPUT_OMITTED } from "@rakazo/core/node/sandbox-command";
import { redactShellStreamBoundary, redactShellStreams } from "./agent-environment.js";

/**
 * Redacts shell output as chunks arrive. A value a later chunk can finish starts in the last
 * length-1 units, so text before that never needs to be scanned again. Rescanning the retained
 * window on every chunk stalls the process once a command prints a lot in small pieces.
 */
export function createShellOutputRedactor(secrets: string[], half: number) {
  const raw = {
    stdout: new BoundedCommandOutput(half),
    stderr: new BoundedCommandOutput(half),
  };
  let seen: string[] = [];
  let live: { stdout: LiveStream; stderr: LiveStream } | undefined;

  // A value longer than the retained window can sit across the cut. That case keeps the
  // bounded scan, which shows nothing once the middle of the output has been dropped.
  const tooLong = () => longest(secrets) - 1 >= half;

  const ensure = () => {
    if (tooLong()) {
      live = undefined;
      seen = secrets.slice();
      return undefined;
    }
    if (!live || !sameSecrets(secrets, seen)) {
      live = live
        ? {
            stdout: migrate(live.stdout, secrets, half),
            stderr: migrate(live.stderr, secrets, half),
          }
        : { stdout: openStream(secrets, half), stderr: openStream(secrets, half) };
      seen = secrets.slice();
    }
    return live;
  };

  const append = (name: "stdout" | "stderr", chunk: string) => {
    if (!chunk) return;
    raw[name].append(chunk);
    ensure()?.[name].push(chunk);
  };

  return {
    appendStdout: (chunk: string) => append("stdout", chunk),
    appendStderr: (chunk: string) => append("stderr", chunk),
    recentStdout: (length: number) => raw.stdout.recent(length),
    recentStderr: (length: number) => raw.stderr.recent(length),
    snapshot(withholdPartial: boolean) {
      if (tooLong())
        return redactRetainedWindows(raw.stdout, raw.stderr, secrets, half, withholdPartial);
      const streams = ensure();
      if (!streams) return { stdout: "", stderr: "" };
      return joinRedacted(streams.stdout, streams.stderr, secrets, withholdPartial);
    },
  };
}

type LiveStream = {
  push(chunk: string): void;
  display(): string;
  preview(): string;
  prefix(length: number): string;
  suffix(length: number): string;
  uncommitted(): string;
  windows(): { head?: string; tail: string };
};

function openStream(
  secrets: string[],
  half: number,
  retained?: { head?: string; tail: string },
): LiveStream {
  const redactor = createStreamingRedactor(secrets, { sanitize: false });
  let head = retained?.head;
  let tail = retained?.tail ?? "";
  // Append-only except when the window compacts, so a chunk does not copy the retained text.
  let display = head === undefined ? tail : `${head}${COMMAND_OUTPUT_OMITTED}${tail}`;
  let storedPrefix = "";
  let storedSuffix = "";
  const remember = (text: string) => {
    const keep = Math.max(longest(secrets), 1);
    if (head === undefined && storedPrefix.length < keep) {
      storedPrefix = (storedPrefix + text).slice(0, keep);
    }
    storedSuffix = (storedSuffix + text).slice(-keep);
  };
  if (display) {
    const keep = Math.max(longest(secrets), 1);
    storedPrefix = display.slice(0, keep);
    storedSuffix = display.slice(-keep);
  }

  const appendEmitted = (text: string) => {
    if (!text) return;
    tail += text;
    display += text;
    remember(text);
    if (head === undefined && tail.length > 2 * half) {
      head = firstChars(tail, half);
      tail = lastChars(tail, half);
      display = `${head}${COMMAND_OUTPUT_OMITTED}${tail}`;
      storedPrefix = head.slice(0, Math.max(longest(secrets), 1));
      return;
    }
    if (head !== undefined && tail.length > 2 * half) {
      tail = lastChars(tail, half);
      display = `${head}${COMMAND_OUTPUT_OMITTED}${tail}`;
    }
  };

  return {
    uncommitted: () => redactor.uncommitted(),
    display: () => display,
    preview: () => redactor.preview(),
    prefix(length: number) {
      return storedPrefix.length <= length ? storedPrefix : storedPrefix.slice(0, length);
    },
    suffix(length: number) {
      return storedSuffix.length <= length ? storedSuffix : storedSuffix.slice(-length);
    },
    windows: () => (head === undefined ? { tail } : { head, tail: lastChars(tail, half) }),
    push(chunk) {
      const emitted = redactor.push(chunk);
      if (emitted) appendEmitted(emitted);
    },
  };
}

function migrate(previous: LiveStream, secrets: string[], half: number): LiveStream {
  const pending = previous.uncommitted();
  const windows = previous.windows();
  const head = windows.head === undefined ? undefined : redactSecrets(windows.head, secrets);
  let tail = redactSecrets(windows.tail, secrets);
  // A value added after this text was printed can still finish in text not yet emitted.
  const pull = Math.max(0, longest(secrets) - 1);
  let prefix = "";
  if (pull > 0 && tail.length > 0) {
    const markerAt = tail.lastIndexOf(REDACTED_MARKER);
    const plainFrom = markerAt === -1 ? 0 : markerAt + REDACTED_MARKER.length;
    const start = Math.max(plainFrom, tail.length - pull);
    prefix = tail.slice(start);
    tail = tail.slice(0, start);
  }
  const next = openStream(secrets, half, { head, tail });
  if (prefix || pending) next.push(`${prefix}${pending}`);
  return next;
}

/**
 * Crossing streams and an unfinished prefix only touch the ends. Reading the whole retained
 * window here would copy it on every chunk.
 */
function joinRedacted(
  stdout: LiveStream,
  stderr: LiveStream,
  secrets: readonly string[],
  withholdPartial: boolean,
) {
  const margin = Math.max(longest(secrets), 1);
  const outDisplay = stdout.display();
  const errDisplay = stderr.display();
  const outPreview = stdout.preview();
  const errPreview = stderr.preview();
  if (
    outDisplay.length + outPreview.length <= margin * 2 &&
    errDisplay.length + errPreview.length <= margin * 2
  ) {
    return redactShellStreamBoundary(
      {
        stdout: outPreview ? `${outDisplay}${outPreview}` : outDisplay,
        stderr: errPreview ? `${errDisplay}${errPreview}` : errDisplay,
      },
      secrets,
      { withholdPartial },
    );
  }
  const outEdge = takeEnd(stdout.suffix(margin), outPreview, margin);
  const errStart = stderr.prefix(margin);
  const errEnd = takeEnd(stderr.suffix(margin), errPreview, margin);
  if (errDisplay.length + errPreview.length <= margin * 2) {
    const joined = redactShellStreamBoundary(
      { stdout: outEdge, stderr: errPreview ? `${errDisplay}${errPreview}` : errDisplay },
      secrets,
      { withholdPartial },
    );
    return {
      stdout: replaceEnd(outDisplay, outPreview, outEdge, joined.stdout),
      stderr: joined.stderr,
    };
  }
  const start = redactShellStreamBoundary({ stdout: outEdge, stderr: errStart }, secrets, {
    withholdPartial,
  });
  const end = withholdPartial
    ? redactShellStreamBoundary({ stdout: "", stderr: errEnd }, secrets, { withholdPartial: true })
    : { stderr: errEnd };
  const stdoutOut = replaceEnd(outDisplay, outPreview, outEdge, start.stdout);
  if (start.stderr === errStart && end.stderr === errEnd) {
    return {
      stdout: stdoutOut,
      stderr: errPreview ? `${errDisplay}${errPreview}` : errDisplay,
    };
  }
  const stderrFull = errPreview ? `${errDisplay}${errPreview}` : errDisplay;
  const startLen = errStart.length;
  const endLen = errEnd.length;
  return {
    stdout: stdoutOut,
    stderr: `${start.stderr}${stderrFull.slice(startLen, stderrFull.length - endLen)}${end.stderr}`,
  };
}

function firstChars(text: string, length: number): string {
  const end = Math.min(length, text.length);
  const code = text.charCodeAt(end - 1);
  return text.slice(0, code >= 0xd800 && code <= 0xdbff && end < text.length ? end - 1 : end);
}

function lastChars(text: string, length: number): string {
  const start = Math.max(text.length - length, 0);
  const code = text.charCodeAt(start);
  return text.slice(code >= 0xdc00 && code <= 0xdfff && start > 0 ? start + 1 : start);
}

function takeEnd(suffix: string, preview: string, margin: number): string {
  if (preview.length >= margin) return preview.slice(-margin);
  if (suffix.length + preview.length <= margin) return `${suffix}${preview}`;
  return `${suffix.slice(-(margin - preview.length))}${preview}`;
}

function replaceEnd(display: string, preview: string, edgeIn: string, edgeOut: string): string {
  if (edgeIn === edgeOut) return preview ? `${display}${preview}` : display;
  const base = preview ? `${display}${preview}` : display;
  return `${base.slice(0, base.length - edgeIn.length)}${edgeOut}`;
}

function longest(secrets: readonly string[]): number {
  let size = 0;
  for (const secret of secrets) if (secret.length > size) size = secret.length;
  return size;
}

function sameSecrets(secrets: readonly string[], seen: readonly string[]): boolean {
  if (secrets.length !== seen.length) return false;
  for (let index = 0; index < secrets.length; index += 1) {
    if (secrets[index] !== seen[index]) return false;
  }
  return true;
}

function redactRetainedWindows(
  stdout: BoundedCommandOutput,
  stderr: BoundedCommandOutput,
  secrets: string[],
  half: number,
  withholdPartial: boolean,
) {
  const out = stdout.windows;
  const err = stderr.windows;
  if (out.head === undefined && err.head === undefined) {
    return redactShellStreams({ stdout: out.tail, stderr: err.tail }, secrets, { withholdPartial });
  }
  const margin = secrets.reduce((max, secret) => Math.max(max, secret.length - 1), 0);
  if (margin >= half) {
    return {
      stdout: out.tail ? COMMAND_OUTPUT_OMITTED : "",
      stderr: err.tail ? COMMAND_OUTPUT_OMITTED : "",
    };
  }
  // Find matches before dropping the context at either cut. Move a cut past
  // any match it intersects in raw text, since redaction changes text lengths.
  const joinedText = out.tail + (err.head ?? err.tail);
  const start = out.head === undefined ? 0 : margin;
  const end = joinedText.length - (err.head === undefined ? 0 : margin);
  const [safeStart, safeEnd] = secretSafeWindow(joinedText, start, end, secrets);
  const joined = redactShellStreams(
    {
      stdout: out.tail.slice(safeStart, safeEnd),
      stderr: joinedText.slice(Math.max(out.tail.length, safeStart), safeEnd),
    },
    secrets,
    { withholdPartial },
  );
  const clipWindow = (text: string, clipStart: number, clipEnd: number) => {
    const [windowStart, windowEnd] = secretSafeWindow(text, clipStart, clipEnd, secrets);
    return text.slice(windowStart, windowEnd);
  };
  return {
    stdout:
      out.head === undefined
        ? joined.stdout
        : redactSecrets(clipWindow(out.head, 0, out.head.length - margin), secrets) +
          COMMAND_OUTPUT_OMITTED +
          joined.stdout,
    stderr:
      err.head === undefined
        ? joined.stderr
        : joined.stderr +
          COMMAND_OUTPUT_OMITTED +
          redactShellStreams(
            { stdout: "", stderr: clipWindow(err.tail, margin, err.tail.length) },
            secrets,
            { withholdPartial },
          ).stderr,
  };
}

function secretSafeWindow(text: string, start: number, end: number, secrets: string[]) {
  if (start === 0 && end === text.length) return [start, end] as const;
  for (const [matchStart, matchEnd] of redactedRanges(text, secrets)) {
    if (matchStart < start && start < matchEnd) start = matchEnd;
    if (matchStart < end && end < matchEnd) end = matchStart;
  }
  return [start, end] as const;
}
