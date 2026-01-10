import sodium from "libsodium-wrappers";

let ready = false;

export async function ensureSodium() {
  if (!ready) {
    await sodium.ready;
    ready = true;
  }
  return sodium;
}
