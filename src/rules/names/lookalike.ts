// Names one slip away from a popular one (T-E14). Only names are compared: nothing is looked up.
// T-B5: a name is compared through an index of the popular names with one letter left out, so the work grows with the
// length of the name (which is bounded), not with the number of popular names.

/** Shorter popular names have too many honest neighbors. */
const SHORTEST = 5;
/** Names up to this length are compared with the most popular ones only, for the same reason. */
const SHORT = 6;
const MOST_POPULAR = 500;
/** Longer than any popular name. */
const LONGEST = 80;
/** A changed part this short, in a name of several parts, is another member of a family (mypy-boto3-sns, -sqs). */
const SHORT_PART = 3;

const squash = (name: string): string => name.replace(/[-_.]/g, '');
/** Letters and digits that look alike, written the same way. */
const skeleton = (name: string): string =>
  squash(name).replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/[1i]/g, 'l').replace(/5/g, 's').replace(/3/g, 'e');
const without = (name: string, i: number): string => name.slice(0, i) + name.slice(i + 1);
const isDigit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9';

/** Is `name` one added, missing, replaced or swapped character away from `popular`, in a way that is a slip? */
function isSlip(name: string, popular: string): boolean {
  let i = 0;
  while (i < name.length && i < popular.length && name[i] === popular[i]) i++;
  const [a, b] = [name[i], popular[i]];
  if (name.length === popular.length && a === popular[i + 1] && b === name[i + 1] && name.slice(i + 2) === popular.slice(i + 2)) return true;
  // A digit added, left out or changed is another version (listr2, cu11 and cu12).
  if (name.length > popular.length) {
    if (name.slice(i + 1) !== popular.slice(i) || isDigit(a)) return false;
  } else if (name.length < popular.length) {
    if (name.slice(i) !== popular.slice(i + 1) || isDigit(b)) return false;
  } else if (name.slice(i + 1) !== popular.slice(i + 1) || (isDigit(a) && isDigit(b))) return false;
  const parts = popular.split(/[-_.]/);
  if (parts.length === 1) return true;
  let end = 0;
  for (const part of parts) {
    end += part.length + 1;
    if (i < end) return part.length > SHORT_PART;
  }
  return true;
}

export class Lookalikes {
  readonly #known: ReadonlySet<string>;
  readonly #rank = new Map<string, number>();
  readonly #squashed = new Map<string, string>();
  readonly #skeletons = new Map<string, string>();
  readonly #shorter = new Map<string, string[]>();

  /** `popular` starts with the most popular name. `known` are honest names that are close to one of them. */
  constructor(popular: readonly string[], known: readonly string[]) {
    this.#known = new Set([...popular, ...known]);
    popular.forEach((name, rank) => {
      if (name.length < SHORTEST || this.#rank.has(name)) return;
      this.#rank.set(name, rank);
      if (!this.#squashed.has(squash(name))) this.#squashed.set(squash(name), name);
      if (!this.#skeletons.has(skeleton(name))) this.#skeletons.set(skeleton(name), name);
      for (const key of new Set([name, ...Array.from(name, (_, i) => without(name, i))])) {
        const list = this.#shorter.get(key);
        if (list === undefined) this.#shorter.set(key, [name]);
        else list.push(name);
      }
    });
  }

  /** The popular name that `name` could be taken for, if any. */
  find(name: string): string | undefined {
    if (name.length < SHORTEST - 1 || name.length > LONGEST || this.#known.has(name)) return undefined;
    const fits = (popular: string | undefined): popular is string =>
      popular !== undefined && (Math.min(name.length, popular.length) > SHORT || (this.#rank.get(popular) ?? 0) < MOST_POPULAR);
    for (const same of [this.#squashed.get(squash(name)), this.#skeletons.get(skeleton(name))]) if (fits(same)) return same;
    for (const key of [name, ...Array.from(name, (_, i) => without(name, i))]) {
      for (const popular of this.#shorter.get(key) ?? []) if (fits(popular) && isSlip(name, popular)) return popular;
    }
    return undefined;
  }
}
