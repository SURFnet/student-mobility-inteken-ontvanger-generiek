# Manual-enrolment integration spec — for institutions building their own "generiek"

This document is for an institution that wants to implement **its own enrolment-receiver
service** (its own version of `student-mobility-inteken-ontvanger-generiek`) instead of
running the generic reference implementation in this repo, and only needs to support the
**manual-enrolment** path (paper/manual learning-agreement, as opposed to the automated
SIS-registration path).

Every item below is tagged:

- **MUST** — part of the wire contract with the broker. If you deviate, the broker or its
  UI breaks.
- **SHOULD** — not checked by the broker, but needed for the student-facing flow to make
  sense end-to-end.
- **MAY / reference-only** — this is simply how the generic implementation happens to do
  it internally. You're free to implement it completely differently as long as the MUST
  items hold.

All claims are sourced from the current code in this checkout: the broker
(`student-mobility-broker/server/src/main/java/broker/...`) and this repo's own
`generiek.api.EnrollmentEndpoint` / `generiek.api.CustomAgreementController`.

## 0. The flow in one picture

```
Browser                         Broker (student-mobility-broker)        Your institution's service
───────                         ─────────────────────────────           ───────────────────────────
1  POST /api/broker/manual-enrolment  ──────────────▶
   (homeInstitutionSchacHome, guestInstitutionSchacHome,
    offeringId, offeringType, alliance?)
                                 302 → clientUrl?step=approve
                                 [session cookie set, carries offering +
                                  customAgreementFields server-side]

2  GET /api/offering (cookie)   ──────────────▶
                                 200 JSON: { guestInstitution, homeInstitution,
                                   authenticationActionUrl,     <- THIS is your registered
                                   enrollmentRequest,              authenticationEndpoint
                                   customAgreementFields, offering }
   ◀──────────────────────────────

3  POST {authenticationActionUrl}  ───────────────────────────────────────────▶  YOU
   = enrollmentRequest fields + customAgreementFields, form-urlencoded
                                                                 ... whatever you want to do:
                                                                 SSO/OIDC/SAML/local login,
                                                                 generate your own correlation id,
                                                                 persist the agreement data ...

4  (eventually) 302 ◀──────────────────────────────────────────────────────────  YOU
   Location: {broker.url}?step=almost&correlationID={yourID}
   or         {broker.url}?error={code}

   Browser lands back on the broker's "almost there" page.
```

Only steps **1–2** (broker's own endpoints) and the two edges touching **step 3/4** are
part of the contract you must satisfy. Everything your service does *between* receiving
the POST in step 3 and issuing the redirect in step 4 — SSO, PDF generation, where you
store state — is entirely up to you.

---

## 1. MUST — the broker calls `GET /api/offering`, which embeds your registered URL

You don't implement this; it's the broker's own endpoint. It matters because of what it
hands the browser, which is then POSTed straight to you in step 3:

```json
{
  "guestInstitution": { "...": "sanitized Institution — no secrets" },
  "homeInstitution":  { "...": "sanitized Institution — no secrets" },
  "authenticationActionUrl": "https://your-domain/your/enrolment/path",
  "enrollmentRequest": {
    "personURI": "...", "personAuth": "HEADER|FORM",
    "associationsURI": "...", "homeInstitution": "...",
    "alliance": "...", "scope": "..."
  },
  "customAgreementFields": { "moduleNaam": "...", "...": "..." },
  "offering": { "...": "raw OOAPI offering" }
}
```

`authenticationActionUrl` is **exactly** the `authenticationEndpoint` value the broker
admin registered for your institution (see §5). Nothing about its path is fixed — the
reference implementation happens to use `/api/enrollment`, but you can register any URL.

---

## 2. MUST — implement `POST {your authenticationEndpoint}`

This is the one inbound endpoint you are required to build.

**Method / content type:** `POST`, `Content-Type: application/x-www-form-urlencoded`.

**Fields you will receive** (merged: `enrollmentRequest` fields + all of
`customAgreementFields`, flattened into one form body):

| field | required | meaning |
|---|---|---|
| `personURI` | **yes** | URL on the *home* institution where the student's person data can be fetched. Treat as opaque unless you intend to call it yourself (§4). |
| `personAuth` | **yes** | `"HEADER"` or `"FORM"` — how `personURI` expects to be authenticated if you call it. |
| `homeInstitution` | **yes** | `schacHome` of the student's home institution. |
| `scope` | **yes** | space-separated scope string registered for the home institution; pass through to your own SSO/OIDC `scope` if you reuse SURFconext/eduID. |
| `associationsURI` | no | URL to post the completed association back to the home institution. Not needed for the pure manual flow — the reference implementation doesn't even keep this field. |
| `alliance` | no | free-text, only present if the original form POST included it. |
| `manualEnrolment` | **yes, effectively** | literal string `"true"`. **This is the only signal that distinguishes a manual-enrolment session from the automated one.** Don't infer manual-ness from "are the custom fields present" — check this flag explicitly. |
| `moduleNaam`, `moduleCode`, `moduleLink`, `thuisinstellingNaam`, `gastinstellingNaam`, `faculteit`, `beschrijving`, `toetsing`, `ingangseisen`, `onderwijsvorm` | no | free-text course/module metadata, already resolved from the offering by the broker. Use as-is for your learning-agreement document; don't re-fetch the offering yourself. |
| `onderwijsperiodeStart`, `onderwijsperiodeEind`, `gastinstellingDeadline` | no | ISO `yyyy-MM-dd` date strings. |
| `aantalEc` | no | numeric string (study load / EC count). |
| `addressType`, `street`, `streetNumber`, `postalCode`, `city`, `countryCode` | no | guest institution's organisation address. The reference implementation carries these through but doesn't render them on its PDF yet — free for you to use. |

**What you do with it:** entirely up to you — authenticate the student (SSO/OIDC/SAML/
local login), mint your own correlation identifier, and persist whatever of the above you
need to produce the learning-agreement document later.

**Security:** this endpoint is intentionally **unauthenticated** at the HTTP layer — the
broker's registry comment literally calls it "Not secured endpoint where the
authentication will start." Don't expect a shared secret or signature on this POST;
authenticate the *student*, not the *request*, once you redirect them into your own
SSO.

**On failure** (e.g. you can't make sense of the fields, or your own downstream
validation rejects the request): redirect to `{broker.url}?error=412` — see §6 for the
full error-code contract. Never return a 4xx/5xx here; the browser is mid-navigation and
expects a redirect either way.

---

## 3. MUST — eventually land the browser back on the broker

However many hops your own SSO/consent/PDF-preview flow takes, it must end with one of:

- **Success:** `302`, `Location: {broker.url}?step=almost&correlationID={yourID}`
  — `{yourID}` is *your own* identifier, chosen by you (UUID, database PK, whatever).
  The broker treats it as an opaque string; it is never validated or re-looked-up by the
  broker itself for the manual flow.
- **Failure:** `302`, `Location: {broker.url}?error={code}` — use the codes in §6.

`broker.url` is a config value you'll be given when your `authenticationEndpoint` /
`schacHome` are registered — it is **not** derivable from any field in the step-3 POST, so
hard-code it in your own config, keyed by which broker instance/environment you're
talking to.

**⚠ Known gap, read before you build your UI around it:** when the broker lands the
browser on `step=almost`, its current reference frontend (`Offering.svelte`) does **not**
render a link to your PDF/learning-agreement — it just shows a generic "not done yet,
check back later" message and redirects onward to the course catalogue. There is no
broker-mediated path back to your service to actually fetch the document at that point.
In the reference implementation the student only ever gets the PDF URL because
generiek's own `/redirect_uri` handler keeps the student on the institution's own domain
(see §4) long enough to show/email them the link *before* sending them to the broker.
**Practically: don't rely on the broker to surface a way back to you. Show or e-mail the
student your document's URL yourself, on your own domain, before you redirect them to
`step=almost`.**

---

## 4. MAY (reference-only) — how the generic implementation fills the gap between §2 and §3

None of this is required; it's documented so you understand *why* the reference
implementation looks the way it does, and so you can lift the parts that are useful.

- It redirects the browser into a real OIDC `authorization_code` flow against SURFconext
  (`oidc.authorization-uri` / `token-uri` / `jwk-set-uri`), carrying all the step-2 form
  fields through the IdP round-trip inside the OIDC `state` parameter (gzip + base64,
  capped at 42 KB to reject decompression bombs), rather than keeping server-side
  session state. You could just as easily keep a server-side session, or use your own
  institution's existing SSO instead of SURFconext.
- After the OIDC callback, it calls back into the home institution's `personURI` to fetch
  name/address/email/phone/programme/student-number. If any of those come back blank, it
  diverts the student to **its own** mini frontend (`client.url`, a separate small
  Svelte app) to fill in the gaps *before* reaching the `step=almost` redirect described
  in §3 — this is also where it shows the PDF download link and the "send to your home
  institution" instructions. This is the natural place to put your own "here's your
  document" page.
- It persists the merged request under a random `UUID` (`correlationID`) in its own
  database, and exposes `GET /api/leerovereenkomst?correlationID=...` → `200`,
  `Content-Type: application/pdf` to serve the generated learning agreement, with a
  best-effort e-mail of the same PDF back to the broker via the call in §5.4. None of this
  is contractual — your `correlationID`, your document format, your delivery mechanism
  (download page, e-mail, portal) are all your own choice.

---

## 5. Registration & outbound calls — what you need to coordinate with the broker admin

### 5.1 Fields the broker admin registers for your institution

(`Institution.java` in the broker; these are the knobs that exist — not all are relevant
to the manual flow, noted below)

| field | relevant to manual flow? | meaning |
|---|---|---|
| `schacHome` | yes | your unique id. |
| `name`, `abbreviation`, `logoURI`, `supportLink`, `privacyEndpoint` | display only | shown in the broker UI. |
| `authenticationEndpoint` | **yes** | the URL you implement per §2. Unauthenticated by design. |
| `personsEndpoint` | only if *you* call back into the home institution for person data (§4-style) | not your endpoint — it belongs to whichever institution is the *home* institution in a given enrolment. |
| `associationsEndpoint` | no | not used in the pure manual path. |
| `registrationEndpoint`, `registrationUser`, `registrationPassword` | **registered but not invoked for manual enrolment** — see §7 | this is the automated-SIS-registration callback (`/api/start` in the reference app), used only by the non-manual flow. The broker's own validation still requires these fields to be non-null for *any* registered institution, so you must supply *something*, but it will never receive a call as part of the manual flow. |
| `scopes` | yes | space-separated OIDC-style scope string, passed to you verbatim as `enrollmentRequest.scope`. |
| `courseEndpoint`, `courseAuthentication(+user/password)`, `useEduHubForOffering` | no, out of scope | this is your OOAPI course-catalogue feed, a separate concern from enrolment. |
| `useQueueIt`, `queueItWaitingRoom`, `queueItSecret` | no | only relevant if you opt into Queue-it waiting-room integration. |

The browser never sees most of these — the broker always sends a *sanitized* version
(`Institution.sanitize()`) to the client, keeping only `schacHome, name, logoURI,
supportLink, privacyEndpoint, abbreviation, courseEndpoint, courseAuthentication,
scopes`. Credentials and your internal endpoint URLs are never exposed client-side.

### 5.2 Config you need on your side

- **`broker.url`** — the broker instance's own base URL, to build the `step=almost` /
  `error=` redirects in §3. Get this from whoever registers your institution; it is
  environment-specific (dev/test/prod all point at different broker instances).

### 5.3 Outbound validation calls (optional, but recommended)

The reference implementation calls back into the broker before trusting the step-3
payload, so it doesn't blindly accept arbitrary `personURI`/`homeInstitution` values from
the browser:

- `POST {broker.url}/api/validate-service-registry-endpoints`
  body `{"personURI": "...", "homeInstitution": "..."}` →
  `{"valid": true|false}`. Validity = `personURI` matches some registered
  institution's `personsEndpoint`, and (if present) `homeInstitution` matches a
  registered `schacHome`.
- `POST {broker.url}/api/persons-uri` body `{"homeInstitution": "..."}` →
  `{"personsURI": "..."}` or `404` — useful if you only trust your own registry lookup
  rather than the URI handed to you in the form POST.

Not calling these is not a protocol violation — the broker never checks whether you did —
but skipping them means you're trusting unauthenticated form data from the browser for
where to go fetch (or believe) personal data about the student. Treat it the way you'd
treat any other user-supplied URL.

### 5.4 Outbound mail-back call (optional)

If you want the broker to also know a copy of the signed/unsigned agreement, or want
parity with the reference implementation's behaviour, you can:

- `POST {broker.url}/api/broker/custom-agreement-mail`, `multipart/form-data`, fields
  `pdf` (file), `to`, `referentienummer` (both required), `studentNaam`, `moduleNaam`
  (optional). **Requires HTTP Basic auth** — credentials are provisioned separately by
  whoever runs the broker (`config.intekenontvanger.user/password` on their side); ask
  for these explicitly, they're not the same as your `registrationUser/Password`.

---

## 6. Error-code contract

These are the only codes the broker's current UI has copy for (`en.js`/`nl.js`); redirect
with `?error={code}` using one of these, or the UI shows a generic/unknown-error message:

| code | when to use | broker UI text |
|---|---|---|
| `400` | malformed/invalid request before you even got far enough to identify the student (analogous to the broker's own "invalid guest/home schacHome") | "Backend error." |
| `404` | you tried to fetch the student's person data and it 404'd | "Your personal information could not be found from {home institution}." |
| `409` | your own session/state expired or was lost between steps | "Your session was lost. Please try again." |
| `412` | the step-3 payload failed your validation (missing required field, failed registry check) | "Your session was lost. Please try again." |
| `417` | your SSO/token exchange failed, or you couldn't decode whatever state you round-tripped | "Your session was lost (Token error). Please try again." |
| `419` | you require an identity claim (e.g. eduID-equivalent) that wasn't present after auth | "Backend error" |

Pick the closest match; introducing new codes just means the student sees a generic
error instead of one of these specific messages — not a hard failure, just a worse UX.

---

## 7. What manual enrolment explicitly does **not** need

- `POST /api/start` (or any `registrationEndpoint`) — that's the automated-SIS path,
  triggered by the broker only when `step=enroll` (non-manual). Manual enrolment is
  gated to `step=almost` specifically *because* it skips this call — approval happens
  out-of-band (paper), not through an API callback.
- Any shared secret / signature on the step-3 POST — see §2's security note.
- Session affinity with the broker — the only thing carried from step 2 to step 4 is
  whatever you choose to encode as your `correlationID`; the broker's own session cookie
  from steps 1–2 is irrelevant to you.
