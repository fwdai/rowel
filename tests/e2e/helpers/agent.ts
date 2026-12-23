import net from "net";
import path from "path";

/**
 * An agent client for the grant dialog's spec: the extension protocol's
 * sealed channel, spoken over the app's broker socket the way `rowel mcp`
 * speaks it, so a spec can raise an `associate` or a grant ask in the app
 * under test and read the reply its dialog settles.
 *
 * In Node rather than through the built `rowel` binary because the binary
 * keeps its client key in the OS secure store on macOS, where a test must
 * not reach, and because a spec needs a request without a run id, which
 * `rowel` never sends. The crypto is the extension's own tweetnacl
 * (`extension/rowel/background/nacl.min.js`), so this speaks exactly what the
 * extension does: native messaging frames (a native-endian u32 length, then
 * JSON), `change-public-keys` in the clear, then every action sealed with
 * NaCl's box under a fresh nonce, the reply under that nonce plus one.
 */

// eslint-disable-next-line @typescript-eslint/no-require-imports
const nacl = require(path.resolve(__dirname, "../../../extension/rowel/background/nacl.min.js"));

const CLIENT_ID = "rowel-e2e";
const PUSHED = ["rowel-signal", "database-locked"];

type Json = Record<string, unknown>;

/** A refusal the broker sent in the clear: its `errorCode` and text. */
export class Refused extends Error {
  constructor(readonly code: number, message: string) {
    super(`refused ${code}: ${message}`);
  }
}

/** The socket of the app the suite drives, in its throwaway data directory. */
export function brokerSocket(): string {
  const dir = process.env.ROWEL_E2E_DB_DIR;
  if (!dir) throw new Error("[e2e] ROWEL_E2E_DB_DIR is not set — run through wdio.conf.ts");
  return path.join(dir, "browser.sock");
}

/** The app ended the connection without answering. */
export class Closed extends Error {
  constructor() {
    super("the app closed the connection");
  }
}

// The Agents switch and the open primary lockbox's agent access, through the
// dev-only bridge (src/lib/e2e.ts). Browser autofill is left as it is.
export async function turnAgentsOn(): Promise<void> {
  const failure = await browser.executeAsync(function (done: (error: string | null) => void) {
    (window as unknown as { __e2eAgents: () => Promise<void> })
      .__e2eAgents()
      .then(() => done(null), (error: unknown) => done(String(error)));
  });
  if (failure) throw new Error(`[e2e] turning agents on failed: ${failure}`);
}

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");
const unb64 = (text: string) => new Uint8Array(Buffer.from(text, "base64"));

// The protocol's nonce increment: little-endian, carrying from the first byte.
function next(nonce: Uint8Array): Uint8Array {
  const out = Uint8Array.from(nonce);
  for (let i = 0, carry = 1; i < out.length && carry; i++) {
    const sum = out[i] + carry;
    out[i] = sum & 0xff;
    carry = sum >> 8;
  }
  return out;
}

export class Agent {
  private readonly keys = nacl.box.keyPair();
  private readonly identity = nacl.box.keyPair();
  private readonly idKey = b64(this.identity.publicKey);
  private hostKey?: Uint8Array;
  private buffer = Buffer.alloc(0);
  private waiting: { resolve: (frame: Json) => void; reject: (error: Error) => void }[] = [];
  private closed = false;

  private constructor(private readonly socket: net.Socket) {
    // The app hangs up instead of answering once the host, or this client's
    // kind, is switched off: whatever was waiting for a reply gets a `Closed`.
    socket.on("close", () => {
      this.closed = true;
      for (const { reject } of this.waiting.splice(0)) reject(new Closed());
    });
    socket.on("error", () => undefined);
    socket.on("data", (chunk: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      while (this.buffer.length >= 4) {
        const length = this.buffer.readUInt32LE(0);
        if (this.buffer.length < 4 + length) break;
        const frame = JSON.parse(this.buffer.subarray(4, 4 + length).toString("utf8")) as Json;
        this.buffer = this.buffer.subarray(4 + length);
        // What the broker pushes unasked, to every connection: a wake-up for
        // the extensions and the lock notice. Neither is a reply.
        if (PUSHED.includes(String(frame.action))) continue;
        this.waiting.shift()?.resolve(frame);
      }
    });
  }

  /** Connect and exchange keys. */
  static async connect(socketPath = brokerSocket()): Promise<Agent> {
    const socket = await new Promise<net.Socket>((resolve, reject) => {
      const s = net.connect(socketPath, () => resolve(s));
      s.once("error", reject);
    });
    const agent = new Agent(socket);
    const nonce = nacl.randomBytes(24);
    const reply = await agent.roundTrip({
      action: "change-public-keys",
      publicKey: b64(agent.keys.publicKey),
      nonce: b64(nonce),
      clientID: CLIENT_ID,
    });
    if (reply.success !== "true" || reply.nonce !== b64(next(nonce))) {
      throw new Error(`[e2e] the key exchange failed: ${JSON.stringify(reply)}`);
    }
    agent.hostKey = unb64(String(reply.publicKey));
    return agent;
  }

  private roundTrip(request: Json): Promise<Json> {
    const body = Buffer.from(JSON.stringify(request), "utf8");
    const length = Buffer.alloc(4);
    length.writeUInt32LE(body.length, 0);
    if (this.closed) return Promise.reject(new Closed());
    const reply = new Promise<Json>((resolve, reject) => this.waiting.push({ resolve, reject }));
    this.socket.write(Buffer.concat([length, body]));
    return reply;
  }

  /** One sealed action: the opened reply, or the refusal it carried. */
  async call(action: string, message: Json = {}): Promise<Json> {
    const nonce = nacl.randomBytes(24);
    const plain = Buffer.from(JSON.stringify({ ...message, action }), "utf8");
    const reply = await this.roundTrip({
      action,
      message: b64(nacl.box(plain, nonce, this.hostKey, this.keys.secretKey)),
      nonce: b64(nonce),
      clientID: CLIENT_ID,
    });
    if (reply.errorCode !== undefined) {
      throw new Refused(Number(reply.errorCode), String(reply.error ?? ""));
    }
    const expected = next(nonce);
    const opened = nacl.box.open(
      unb64(String(reply.message)),
      expected,
      this.hostKey,
      this.keys.secretKey,
    );
    if (!opened) throw new Error(`[e2e] a reply to ${action} did not open`);
    const inner = JSON.parse(Buffer.from(opened).toString("utf8")) as Json;
    if (inner.success !== "true" || inner.action !== action) {
      throw new Error(`[e2e] a bad reply to ${action}: ${JSON.stringify(inner)}`);
    }
    return inner;
  }

  /**
   * Whether the app answers on its socket at all: false when nothing listens
   * there, and when what listens hangs up on the key exchange.
   */
  static async reachable(): Promise<boolean> {
    try {
      (await Agent.connect()).close();
      return true;
    } catch {
      return false;
    }
  }

  /** Ask to be let in the way a browser extension does: with no hello. */
  associateExtension(): Promise<Json> {
    return this.call("associate", { key: b64(this.keys.publicKey), idKey: this.idKey });
  }

  /**
   * The proof an agent or sidecar is let in by (`rowel_broker::proof`): a box
   * from the identity key to the host's session key over both session keys
   * and the identity key, sent as the nonce and then the box.
   */
  private keyProof(): string {
    if (!this.hostKey) throw new Error("[e2e] a key proof needs the key exchange first");
    const transcript = Buffer.concat([
      Buffer.from("rowel client key proof v1", "utf8"),
      this.keys.publicKey,
      this.hostKey,
      this.identity.publicKey,
    ]);
    const nonce = nacl.randomBytes(24);
    const sealed = nacl.box(transcript, nonce, this.hostKey, this.identity.secretKey);
    return b64(Buffer.concat([nonce, sealed]));
  }

  /** What this agent's rules and grants let it see in the open lockbox. */
  listVisible(): Promise<Json> {
    return this.call("list-visible");
  }

  /** Ask to be let in as an agent; settles once the app's dialog is answered. */
  associate(platform = "claude-code"): Promise<Json> {
    return this.call("associate", {
      key: b64(this.keys.publicKey),
      idKey: this.idKey,
      keyProof: this.keyProof(),
      hello: { kind: "agent", platform },
    });
  }

  /** Ask to log into `origin` with any login of the lockbox, under `runId` if given. */
  requestLogin(origin: string, runId?: string, reason?: string): Promise<Json> {
    return this.call("request-grant", {
      ...(runId ? { runId } : {}),
      ...(reason ? { reason } : {}),
      items: "lockbox",
      targets: [{ origin }],
      modes: ["fill"],
    });
  }

  endGrant(grantId: string): Promise<Json> {
    return this.call("end-grant", { grantId });
  }

  close(): void {
    this.socket.destroy();
  }
}
