// Passkey server (Cloudflare Worker). Secret: SERVICE_ACCOUNT (Firebase service account JSON)
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import { jwtVerify, createRemoteJWKSet, SignJWT, importPKCS8 } from "jose";

const PROJECT = "ultrasonic-attendence-system";
const RP_ID = "ultrasonic-attendance-system-v2.vercel.app";
const ORIGIN = `https://${RP_ID}`;
const DOCS = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;
const KEYS = createRemoteJWKSet(new URL(
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"));
const CORS = {
  "Access-Control-Allow-Origin": ORIGIN,
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
};

async function userEmail(req) {
  const token = (req.headers.get("Authorization") || "").replace("Bearer ", "");
  const { payload } = await jwtVerify(token, KEYS, {
    issuer: `https://securetoken.google.com/${PROJECT}`, audience: PROJECT,
  });
  if (!payload.email_verified) throw Error("Email verified nahi hai");
  return payload.email.toLowerCase();
}

async function adminToken(env) {
  const sa = JSON.parse(env.SERVICE_ACCOUNT);
  const assertion = await new SignJWT({ scope: "https://www.googleapis.com/auth/datastore" })
    .setProtectedHeader({ alg: "RS256" }).setIssuer(sa.client_email)
    .setAudience("https://oauth2.googleapis.com/token").setIssuedAt().setExpirationTime("5m")
    .sign(await importPKCS8(sa.private_key, "RS256"));
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }),
  });
  return (await res.json()).access_token;
}

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
    const reply = (data, status = 200) => Response.json(data, { status, headers: CORS });
    try {
      const email = await userEmail(req);
      const auth = { Authorization: `Bearer ${await adminToken(env)}` };
      const url = (path) => `${DOCS}/${path}/${encodeURIComponent(email)}`;
      const save = async (path, fields) => {
        const res = await fetch(url(path), { method: "PATCH", headers: auth, body: JSON.stringify({ fields }) });
        if (!res.ok) throw Error("Database error");
      };
      const student = await fetch(url("students"), { headers: auth });
      if (!student.ok) throw Error("Student registered nahi hai");

      const res = await fetch(url("passkeys"), { headers: auth });
      if (!res.ok && res.status !== 404) throw Error("Database error");
      const data = res.ok ? JSON.parse((await res.json()).fields.json.stringValue) : {};
      const store = (value) => save("passkeys", { json: { stringValue: JSON.stringify(value) } });
      const body = await req.json();

      if (new URL(req.url).pathname === "/options") {
        const register = !data.cred;
        const options = register
          ? await generateRegistrationOptions({
              rpName: "SonicMark", rpID: RP_ID, userName: email,
              authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "preferred", userVerification: "required" },
            })
          : await generateAuthenticationOptions({
              rpID: RP_ID, userVerification: "required", allowCredentials: [{ id: data.cred.id }],
            });
        await store({ ...data, challenge: options.challenge, expires: Date.now() + 120000 });
        return reply({ register, options });
      }

      if (!data.challenge || Date.now() > data.expires) throw Error("Dobara try karo");
      const expected = {
        response: body.response, expectedChallenge: data.challenge,
        expectedOrigin: ORIGIN, expectedRPID: RP_ID, requireUserVerification: true,
      };
      let cred;
      if (!data.cred) {
        const v = await verifyRegistrationResponse(expected);
        if (!v.verified) throw Error("Passkey fail");
        const c = v.registrationInfo.credential;
        cred = { id: c.id, publicKey: btoa(String.fromCharCode(...c.publicKey)), counter: c.counter };
      } else {
        const publicKey = Uint8Array.from(atob(data.cred.publicKey), (ch) => ch.charCodeAt(0));
        const v = await verifyAuthenticationResponse({ ...expected, credential: { ...data.cred, publicKey } });
        if (!v.verified) throw Error("Passkey fail");
        cred = { ...data.cred, counter: v.authenticationInfo.newCounter };
      }
      await store({ cred }); // challenge ek hi baar chalega
      await save("verified", {
        deviceId: { stringValue: String(body.deviceId) },
        at: { timestampValue: new Date().toISOString() },
      });
      return reply({ ok: true });
    } catch (e) {
      return reply({ error: e.message }, 400);
    }
  },
};
