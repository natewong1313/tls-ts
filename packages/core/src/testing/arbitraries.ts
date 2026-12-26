import { Arbitrary, Effect, Option, Schema } from "effect";
import { expect } from "vite-plus/test";

/**
 * Checks a property and fails with the shrunk counterexample and its replay token.
 *
 * The property calls `reached` to name the cases an input exercised. The test also fails when a
 * `mustReach` case never came up, so a weakened generator cannot leave it passing on nothing.
 *
 * A failed `expect` is a defect. `checkEffect` shrinks failures but not defects, so the property runs
 * sandboxed, which turns one into the other.
 *
 * @param options - Overrides for the check, such as a lower `runs`.
 */
export const checkProperty = <A, Label extends string, E, R>(
  arbitrary: Arbitrary.Arbitrary<A>,
  mustReach: readonly Label[],
  property: (value: A, reached: (label: NoInfer<Label>) => void) => Effect.Effect<void, E, R>,
  options: Option.Option<Arbitrary.CheckOptions> = Option.none(),
) =>
  Effect.gen(function* () {
    const seen = new Set<Label>();
    const result = yield* Arbitrary.checkEffect(
      arbitrary,
      (value) =>
        Effect.suspend(() => property(value, (label) => void seen.add(label))).pipe(
          Effect.as(true),
          Effect.sandbox,
        ),
      { runs: 1000, ...Option.getOrElse(options, () => ({})) },
    );
    const failure = Arbitrary.formatCheckFailure(result);
    if (failure !== undefined) return yield* Effect.die(new Error(failure));
    expect(
      mustReach.filter((label) => !seen.has(label)),
      "cases the generator never reached",
    ).toEqual([]);
  });

export const integer = (minimum: number, maximum: number) =>
  Arbitrary.schema(Schema.Int.check(Schema.isBetween({ minimum, maximum })));

export const pick = <const A>(items: readonly A[]) =>
  Arbitrary.map(integer(0, items.length - 1), (index) => items[index]);

const byte = integer(0, 255);

export const byteString = (minLength: number, maxLength: number) =>
  Arbitrary.map(Arbitrary.array(byte, { minLength, maxLength }), (bytes) => Uint8Array.from(bytes));

const LETTERS = "abcdefghijklmnopqrstuvwxyz";
const ALPHANUMERIC = `${LETTERS}0123456789`;
const LABEL_CHARACTERS = `${ALPHANUMERIC}-`;

/** A DNS label that `normalizeHostname` accepts. */
const dnsLabel = () =>
  Arbitrary.map(
    Arbitrary.all({
      first: pick(ALPHANUMERIC.split("")),
      middle: Arbitrary.array(pick(LABEL_CHARACTERS.split("")), { minLength: 0, maxLength: 61 }),
      last: pick(ALPHANUMERIC.split("")),
    }),
    ({ first, middle, last }) => [first, ...middle, last].join(""),
  );

/** An ASCII DNS hostname that `normalizeHostname` accepts, with one to three labels. */
export const dnsHostname = () =>
  Arbitrary.map(Arbitrary.array(dnsLabel(), { minLength: 1, maxLength: 3 }), (labels) => {
    const last = labels[labels.length - 1].replace(/^\d/u, "a");
    return [...labels.slice(0, -1), last].join(".");
  });
