import { Result } from "effect";
import { snapshot } from "./bytes";
import { Alert, alert } from "./errors";
import { HandshakeType, readMessage } from "./wire";

const VERIFY_DATA_LENGTH = 32;

/** Admits one client Finished, so a client cannot try a second one after the first fails. */
export class FinishedGate {
  private pending = true;

  /**
   * Reads the message's verify_data into a new buffer.
   *
   * The first call closes the gate, even if it fails.
   */
  claim(bytes: Uint8Array) {
    if (!this.pending) {
      return Result.fail(alert(Alert.UnexpectedMessage, "Client Finished already consumed."));
    }
    this.pending = false;
    return Result.gen(function* () {
      const body = yield* readMessage(bytes, HandshakeType.Finished);
      const verifyData = yield* body.readBytes(VERIFY_DATA_LENGTH);
      yield* body.end();
      return snapshot(verifyData);
    });
  }
}
