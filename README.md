# COLDSTEEL — Solstice concept

I started COLDSTEEL because I wanted to turn an idea I had carried for years into something I could build, inspect and improve. I wanted a clearly specified encryption primitive, practical services around it, and a path toward hardware implementation. For this first concept, I want to explain the idea, show the working pieces and be straightforward about what remains to be done.

COLDSTEEL is an experimental reference and systems prototype. My eventual goal is production use after independent review and appropriate validation. This concept is not ready to protect production data.

## Why COLDSTEEL

I chose the name COLDSTEEL because I wanted something precise, restrained and durable. I wanted the same qualities in the specification, interfaces and implementation: something lean, clean and extensible, built with care. The name reflects that design intent; security claims still need independent evidence.

## My motivation

I have had a serious interest in cryptography and cryptosystems for over 20 years. I carried the idea behind COLDSTEEL for a long time before this repository existed. In late 2026, I began turning it into a documented implementation.

As a systems engineer, I work in the trenches of the security ecosystem. I see firsthand how vulnerabilities, breaches and cyberattacks affect people, and I deal with that pressure in my own work. Behind each incident are people trying to keep essential systems running and protect those who depend on them.

A December 18, 2026 [TechCrunch article, “Cybersecurity leaders are not alright,”](https://techcrunch.com/2026/12/18/cybersecurity-leaders-are-not-alright/) gave me the final push to begin this project. Its accounts of exhausted security leaders, mounting stress and prolonged sleeplessness brought home the human cost of this work. That was difficult to read about the field I work in, and it made an idea I had held for years feel more urgent.

COLDSTEEL is my effort to turn that longstanding interest into something concrete, documented and open to independent criticism. I want to contribute to the broader defensive effort with careful engineering, clear limits and a willingness to improve the work.

> I am a white hat, and as such, I firmly believe that the best offense is a good *defense*

## Origins and influences

I always wondered what it would be like if BATON and FIREFLY ever decided to get married and have a baby - all I know about either of them is what is in the public domain, but from what I was able to infer, that is how I came to this project: I wanted something lean, clean, durable and extensible.

That curiosity led me to explore a lean encryption design with authenticated key establishment and key management around a separate symmetric data engine. I used Serpent and other established ciphers as reference points during the early substitution-permutation studies. My interest in the HiFn 7955 brought dedicated acceleration, chip design, and firmware into the project scope.

Given the state of things nowadays, Python seemed to make the most sense for the reference implementation.

My experience building things in containers also influenced the design. That work gets you thinking about components with a clear purpose, defined interfaces and their own lifecycle, then figuring out how they fit together. I carried that way of thinking into COLDSTEEL's modular architecture.

These influences describe the project's history and architectural interests. COLDSTEEL makes no claim to reconstruct undisclosed legacy designs, provide BATON or FIREFLY compatibility, or inherit another cipher's security properties.

## Design choices and rationale

> KISS: Keep It Simple, Sweetheart

I wanted each part to have a clear job. I separated the fixed block primitive from key establishment, authorization, credential handling, storage and transport, then gave those services their own interfaces, state ownership and failure behavior. Every extra moving part needs a reason to be there.

Secure system design principles guided the whole effort: separate responsibilities, use least privilege, make trust boundaries explicit, distinguish key uses and decide how failures should be handled. Those principles gave the pieces a common direction and helped me organize the system.

Within the primitive, I chose an alternating UFN with unequal branches and a KMAC256-based round function. Around it, I used purpose-specific key domains, authenticated context and controlled output release. The [design rationale](docs/design-rationale.md) explains my thinking and the evidence still needed to assess the complete construction.

## What is included

I have kept this concept release focused on one current software baseline:

- A 128-bit-block, 256-bit-key unbalanced Feistel implementation with 64 KMAC256-based rounds.
- Authenticated records, files and sectors.
- Python, native CPU and OpenCL execution paths, with public vectors and source tests.
- Separate key-management and privacy prototypes.

A brief architecture overview explains the dedicated hardware direction and its unfinished integration.

Start with the [platform quick start](docs/platform-quick-start.md) for Windows, Linux and Apple setup and current coverage. The [concept guide](docs/how-coldsteel-works.md) and [UFN quick start](reference/ufn-python/README.md) walk through sector sealing and unsealing, generation state, staged file output and the boundary between runnable software and hardware plans. The Solstice candidate is `0.1.0-concept-rc1`. It carries the tested software runtime `0.9.3.dev1` and the fixed primitive profile v0.1; these are separate version identifiers. The component quick starts list the available commands and pinned dependencies.

## Implementation specification

I included the [implementation-specification appendix](docs/implementation-specification.md) so others can follow the implemented operations and check the work. It gives the exact UFN, key-domain, authentication and counter equations, plus file and sector encodings, public vectors, a machine-readable parameter table and a reproducible functional conformance checker. It specifies implemented behavior; it does not establish a security margin or production approval.

## Limits

Functional tests help me check that the implementation behaves as specified. They do not establish a security margin, complete-system proof, physical protection or production approval. Sector freshness needs trusted external state; file staging and process-crash recovery do not establish physical power-loss durability.

GPU results depend on the workload and device. The [recorded backend validation](docs/backend-validation.md) covers the selected Apple/ARM, Windows/AMD, Windows/NVIDIA and Linux/Intel configurations, with sustained Apple measurements and separately scoped historical process-recovery results.

I have not finished a disk driver, completed PCIe accelerator card, fabricated chip or FIPS-validated module. Those remain separate engineering goals.

## License and participation

I use Apache-2.0 for the original code and original documentation in this concept. Existing third-party terms and attribution still apply; see [licensing](LICENSING.md) and the [third-party notices](THIRD_PARTY_NOTICES.md). The [contribution guide](CONTRIBUTING.md) and [security policy](SECURITY.md) describe participation, reporting and the limits of support.

I welcome careful criticism and reproducible implementation work. I want this first concept to be a useful starting point, clear about its limits and open to improvement.

---

**Solstice — `0.1.0-concept-rc1`.** This is a concept candidate for review, not a production release. See the [release notes](RELEASE-NOTES.md), [component inventory](docs/components.json) and [release boundaries](docs/RELEASE-BOUNDARIES.md).
