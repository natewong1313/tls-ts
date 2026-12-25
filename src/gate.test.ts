import { Result } from "effect";
import { expect, it } from "vite-plus/test";
import { FinishedGate } from "./gate";

const FINISHED = 20;
const KEY_UPDATE = 24;

const finished = (type: number, declared: number, actual: number) =>
  Uint8Array.of(type, 0, 0, declared, ...new Uint8Array(actual).fill(7));

it("admits only a whole Finished, and only as the first message", () => {
  for (const type of [FINISHED, KEY_UPDATE]) {
    for (const declared of [31, 32, 33]) {
      for (const actual of [31, 32, 33]) {
        const gate = new FinishedGate();
        const first = gate.claim(finished(type, declared, actual));
        const whole = type === FINISHED && declared === 32 && actual === 32;
        if (whole) expect(first).toEqual(Result.succeed(new Uint8Array(32).fill(7)));
        else {
          expect(first).toMatchObject({ failure: { description: type === FINISHED ? 50 : 10 } });
        }
        expect(gate.claim(finished(FINISHED, 32, 32))).toMatchObject({
          failure: { description: 10 },
        });
      }
    }
  }
});
