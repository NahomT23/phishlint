export type Verdict = "no_signals" | "suspicious" | "high_risk";

export interface Reason {
  /** Stable name of the check, such as "brand_misplaced". */
  check: string;
  /** Points this added to the score. */
  weight: number;
  /** Plain-language explanation. The wording may change; match on `check`. */
  message: string;
}

export interface Report {
  /** Risk from 0 to 100. A rule-based score, not a probability. */
  score: number;
  verdict: Verdict;
  /** Warning signs, strongest first. */
  reasons: Reason[];
  /** The host a browser would really connect to first. */
  host?: string;
  /** The part of the host somebody registered. */
  domain?: string;
}

/**
 * Analyzes one link without opening it.
 *
 * The first call loads WebAssembly; later calls are fast. Rejects with an
 * `Error` if the text is not a web link, which does not mean it is harmless.
 */
export function analyze(link: string): Promise<Report>;
