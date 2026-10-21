# Web Application Security Write-up - Authentication & Access-Control Flaws

> A walkthrough of three real vulnerabilities I found while penetration testing a
> web application, written to show *how* I approached them rather than just *what*
> they were. All details have been sanitised: the target name, domain, and any
> client-specific data have been removed, and the examples below use a fictional
> application (`example-app`) in place of the real one. The testing was authorised.

**Author:** Mateja Marjanović
**Focus:** Web application penetration testing (manual-first)
**Tooling:** Burp Suite, curl, custom Python scripts

---

## Table of contents

1. [Context & approach](#context--approach)
2. [Finding 1 - Authentication bypass via client-controlled verification flags](#finding-1--authentication-bypass-via-client-controlled-verification-flags)
3. [Finding 2 - Unrestricted file upload (and a null-byte filename trick)](#finding-2--unrestricted-file-upload-and-a-null-byte-filename-trick)
4. [Finding 3 - No rate limiting on a verification endpoint (with a Python PoC)](#finding-3--no-rate-limiting-on-a-verification-endpoint-with-a-python-poc)
5. [What I took away from this](#what-i-took-away-from-this)

---

## Context & approach

This was a grey-box test of a web application that let users register, log in, and
perform actions tied to their account. I had normal user access and the goal was to
see how far I could push the application's authentication and access-control logic.

My approach throughout was manual-first: I used automated tools to map the
application and catch low-hanging issues, but the interesting findings came from
reading how the application behaved, forming a hypothesis about what it *assumed*,
and then testing whether that assumption held. The three findings below all came
from that same habit - asking "what does the server trust that it shouldn't?"

---

## Finding 1 - Authentication bypass via client-controlled verification flags

### The hypothesis

The application required users to verify their email and phone before their account
was considered trustworthy. When I registered normally, the signup request sent a
JSON body to the registration API. Looking at that body in Burp, two fields stood
out:

```json
{
  "firstName": "Test",
  "lastName":  "Tester",
  "email":     "tester@example.com",
  "phoneNumber": "+10000000000",
  "password":  "Example123!",
  "confirmPassword": "Example123!",
  "isEmailVerified": false,
  "isPhoneVerified": false
}
```

The server was *sending me* two booleans - `isEmailVerified` and
`isPhoneVerified` - as part of the account it created. That raised an obvious
question: **what happens if the client sends them set to `true`?**

The assumption I suspected the server was making: *"these flags reflect our own
verification state, so we can trust them."* If that assumption was wrong - if the
server simply stored whatever the client sent - then verification could be skipped
entirely.

### Testing it

I intercepted the signup request and flipped both flags to `true`:

```json
{
  "email": "tester@example.com",
  "phoneNumber": "+10000000000",
  "password": "Example123!",
  "confirmPassword": "Example123!",
  "isEmailVerified": true,
  "isPhoneVerified": true
}
```

The server responded:

```json
{"message": "Registration successful. Your email and phone number have been verified. You can now log in."}
```

No code was ever sent to an email or phone. The account was created as fully
verified, purely because the client said so. I then logged in with it successfully
to confirm the account was actually usable, not just created.

To narrow down *which* check was broken, I tried the two flags independently. With
only `isEmailVerified: true` the account went through; with only
`isPhoneVerified: true` it still asked for the email code. That told me the
verification gate only ever checked the email flag - so controlling that one field
was enough.

### Why it matters

This is a broken-authentication / access-control issue: a trust boundary that
should live on the server had been handed to the client. The impact is that anyone
can create unlimited "verified" accounts without owning the email or phone they
registered with. For an application where a verified account implies a real,
traceable person, that undermines the whole point of verification - it enables fake
accounts at scale and any abuse that builds on them.

### The fix

The server must never accept client-supplied verification state. The flags should
be initialised to `false` on every new registration and set to `true` only after
the server itself has confirmed a one-time code it generated and sent. More
broadly: any field that represents a security decision has to be owned by the
server, not read back from the request.

**The lesson:** when the client sends you a field, ask what happens if the client
lies.

---

## Finding 2 - Unrestricted file upload (and a null-byte filename trick)

### The hypothesis

The application let users upload a profile picture. File uploads are one of the
highest-value things to test on a web app, because a server that stores and serves
attacker-controlled files can sometimes be pushed into executing them. The question
I always ask here: **does the server decide what a file is by its name, or by its
contents?**

### Testing it

First I uploaded a plain image to see the normal flow and where the file ended up.
The response told me the stored path, and the file was reachable from the web.

Then I tried to upload a file containing server-side code (a small PHP payload)
instead of an image. A naive filter blocks anything not ending in `.png`/`.jpg`, so
I tested whether I could sneak an executable extension past it using a **null-byte
filename**:

```
profile.php%00.png      (single-encoded null byte)
profile.php%2500.png    (double-encoded null byte)
```

The idea: some stack components stop reading a filename at the null byte, so the
name passes an extension check as "`.png`" but may be written to disk as "`.php`".
The double-encoded `%2500` matters because the value is decoded more than once as
it passes through layers, and a single `%00` is sometimes caught or normalised
before it reaches the component that matters.

The upload succeeded and the file was stored in a web-accessible location. I then
requested it directly to see whether it would execute:

```
GET /uploads/profile.php%2500.png?cmd=id
```

### The honest result

**The code did not execute** - the server's runtime had PHP execution disabled in
that directory, so I did not achieve remote code execution. But the file *was*
accepted and stored, extension-smuggling and all. I verified this by requesting the
stored file directly and getting a `200 OK` back.

I want to be precise about this because it matters for how you report severity: I
could not prove RCE, so I did not claim it. What I *could* prove was that the upload
validation was broken and that attacker-chosen server-side files were being stored
in a web-reachable path. That's a real issue on its own - it's one server-config
change away from code execution, and it already allows hosting malicious content,
storage abuse, and serving fake files from a trusted domain.

### The fix

Validate the file by its actual content (magic bytes / MIME sniffing), not its
extension. Re-encode accepted images so any embedded payload is stripped. Store
uploads outside the web root and serve them through a handler, give them random
names, and make sure the upload directory can never execute code.

**The lesson:** report what you proved, not what you hoped. "Broken upload
validation, no RCE achieved" is honest and still valuable; "RCE" would have been a
lie that a competent reviewer would catch.

---

## Finding 3 - No rate limiting on a verification endpoint (with a Python PoC)

### The hypothesis

The application confirmed accounts with a short numeric code. When I saw it was only
**4 digits** (`0000`–`9999`), the first thing I wanted to know was: **is there
anything stopping me from just trying all 10,000?**

### Testing it

Rather than click through a UI thousands of times, I wrote a small Python script to
send verification attempts back to back and watch for any sign of throttling - a
`429`, a `Retry-After` header, a lockout message, anything. Here's a trimmed version
of the logic (sanitised - no real host or token):

```python
import httpx

TARGET = "https://example-app.local/api/verify"   # placeholder
EMAIL  = "tester@example.com"

def attempt(code):
    r = httpx.post(TARGET, json={"email": EMAIL, "code": f"{code:04d}"})
    return r.status_code

throttled = False
for code in range(0, 10000):
    status = attempt(code)
    if status == 429:
        print(f"[+] Rate limited after reaching code {code:04d}")
        throttled = True
        break
    # also watch for Retry-After / lockout wording in the body here

if not throttled:
    print("[-] No rate limiting observed across the attempts sent")
```

The script sent a large number of attempts from a single source and **never** got a
`429`, a `Retry-After`, or any lockout. Every wrong code just came back as a normal
failure, and another attempt was always accepted.

### Why it matters

A 4-digit code has only 10,000 possibilities. With no rate limiting, an attacker can
exhaust the entire space quickly and confirm an account (or a contact method)
without consent. The small keyspace and the missing throttle combine into a real
account-takeover path - neither alone would be as serious.

### The fix

Rate-limit verification per account and per IP, add progressive backoff and a
lockout/CAPTCHA after a few failures, and make the code longer (6+ digits). Each of
those raises the cost of brute force; together they make it impractical.

**The lesson:** two "small" issues (a short code, a missing limit) can multiply into
one serious one. Always look at how findings combine, not just each in isolation.

---

## What I took away from this

The thread running through all three findings is the same: **I looked for things
the server trusted that it shouldn't** - a client-sent flag, a filename, a client's
willingness to stop after a few tries. None of these needed exotic tooling; they
needed reading the application carefully, forming a hypothesis, and testing it
honestly.

I also tried to be disciplined about *reporting*: proving impact where I could,
and clearly saying where I couldn't (the upload that stored code but didn't execute
it). I'd rather under-claim and be trusted than over-claim and be caught.

If you're reviewing this as part of an application: I'm an IT student focused on
web application security, currently preparing for the BSCP and CPTS, and I'm happy
to walk through any of this in more depth.
