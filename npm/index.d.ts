export type Verdict = "no_signals" | "suspicious" | "high_risk";

export interface Reason {
  /** Stable name of the check, such as "brand_misplaced". */
  check: string;
  /** Points this added to the score. */
  weight: number;
  /** Plain-language explanation. The wording may change; match on `check`. */
  message: string;
  /** The brand being imitated or mentioned, such as "PayPal". */
  brand?: string;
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
  /**
   * The full address a browser would open. Missing for links such as
   * `javascript:` and `ms-word:`, which should not be made clickable.
   */
  url?: string;
  /**
   * Where a known redirect link, such as `google.com/url?q=...`, finally leads, or
   * the address that a link such as `ms-word:` gives to an app.
   */
  destination?: string;
}

export interface FoundLink {
  /** The link as written in the message. */
  text: string;
  /** Where it starts, so that `message.slice(start, end) === text`. */
  start: number;
  end: number;
  report: Report;
}

export interface TextReport {
  /** The score of the riskiest link, or 0 without links. The words are not judged. */
  score: number;
  verdict: Verdict;
  /** Every link found, in the order of the message. */
  links: FoundLink[];
}

export interface AnalyzeOptions {
  /**
   * The text people see for this link, if it is not the link itself. Text that
   * shows one website while the link opens another is flagged.
   */
  text?: string;
}

export interface Brand {
  /** The name as it appears in domains: Latin letters and digits. */
  name: string;
  /** Every domain the brand really uses. Subdomains are included. */
  domains: string[];
  /** Set this if the name is also an everyday word, to avoid false alarms. */
  commonWord?: boolean;
}

export interface Settings {
  /** Your own brands to protect from imitation, on top of the built-in ones. */
  brands?: Brand[];
  /** Sites whose name, ending and hosting should not be flagged. */
  trusted?: string[];
  /** Known harmful domains, or links to single pages. Always high risk. */
  blocked?: string[];
}

export interface Analyzer {
  /** Like the `analyze` function, without waiting. Throws if it is not a web link. */
  analyze(link: string, options?: AnalyzeOptions): Report;
  /** Like the `analyzeText` function, without waiting. */
  analyzeText(text: string): TextReport;
}

/**
 * Analyzes one link without opening it.
 *
 * The first call loads WebAssembly; later calls are fast. Rejects with an
 * `Error` if the text is not a web link, which does not mean it is harmless.
 */
export function analyze(link: string, options?: AnalyzeOptions): Promise<Report>;

/** Finds and analyzes every link in a message. */
export function analyzeText(text: string): Promise<TextReport>;

/**
 * Creates an analyzer with your own brands, trusted sites and blocklist. Create it
 * once and reuse it. Rejects with an `Error` if a setting is not valid.
 */
export function createAnalyzer(settings?: Settings): Promise<Analyzer>;
