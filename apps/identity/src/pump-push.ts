import { createIdentityDb } from "./db/index.js";
import { sendViaHttp2 } from "./native-apns.js";
import { sweepNativeDeliveries } from "./native-delivery.js";
import { nativeDeliveryOptions } from "./native-providers.js";

const { DATABASE_URL, DATABASE_AUTH_TOKEN } = process.env;
const options = nativeDeliveryOptions(process.env, sendViaHttp2);
if (!DATABASE_URL || (!DATABASE_URL.startsWith("file:") && !DATABASE_AUTH_TOKEN) || !options.apns) {
  console.error("Configure the intended Identity database and APNs credentials.");
  process.exit(1);
}

const { client, db } = createIdentityDb({ url: DATABASE_URL, authToken: DATABASE_AUTH_TOKEN });
try {
  await sweepNativeDeliveries(db, options);
} catch {
  console.error("Native notification delivery did not complete.");
  process.exitCode = 1;
} finally {
  client.close();
}
