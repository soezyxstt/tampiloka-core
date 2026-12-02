import { connect } from "node:http2";
import type { ApnsTransport } from "./native-providers.js";

export const sendViaHttp2: ApnsTransport = (host, token, headers, body) =>
  new Promise((resolve, reject) => {
    const client = connect(`https://${host}`);
    const timer = setTimeout(() => client.destroy(new Error("APNS_TIMEOUT")), 8_000);
    let status: number | undefined;
    function settle(error?: Error) {
      clearTimeout(timer);
      client.destroy();
      if (error || status === undefined) reject(new Error("APNS_UNAVAILABLE"));
      else resolve(status);
    }
    client.once("error", settle);
    const stream = client.request({ ...headers, ":method": "POST", ":path": `/3/device/${token}` });
    stream.once("error", settle);
    stream.once("response", response => { status = response[":status"]; });
    stream.once("end", () => settle());
    stream.resume();
    stream.end(body);
  });
