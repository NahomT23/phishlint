import { Analyzer } from "./wasm/phishlint.js";

// A typing mistake such as `brand` must not silently turn protection off.
function checkNames(object, allowed) {
  const wrong = Object.keys(object ?? {}).find((name) => !allowed.includes(name));
  if (wrong !== undefined) throw new Error(`unknown setting "${wrong}"; use ${allowed.join(", ")}`);
}

function checkSettings(settings) {
  checkNames(settings, ["brands", "trusted", "blocked"]);
  for (const brand of settings?.brands ?? []) checkNames(brand, ["name", "domains", "commonWord"]);
}

// Everything but loading WebAssembly is the same in Node, browsers and Edge.
export function createApi(load) {
  const create = (settings) => {
    checkSettings(settings);
    const analyzer = new Analyzer(settings);
    return {
      analyze: (link, options) => analyzer.analyze(link, options?.text),
      analyzeText: (text) => analyzer.analyzeText(text),
    };
  };
  let builtIn;
  const getBuiltIn = async () => {
    await load();
    return (builtIn ??= create());
  };
  return {
    analyze: async (link, options) => (await getBuiltIn()).analyze(link, options),
    analyzeText: async (text) => (await getBuiltIn()).analyzeText(text),
    createAnalyzer: async (settings) => {
      await load();
      return create(settings);
    },
  };
}
