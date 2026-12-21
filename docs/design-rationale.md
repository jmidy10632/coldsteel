# Design choices and rationale

> Intuition: The direct knowing or learning of something without the conscious use of reasoning; Immediate understanding.

Intuition was critically important here. It helped me see how the pieces could fit together and decide what was worth exploring.

> KISS: Keep It Simple, Sweetheart

I wanted something lean, clean, durable and extensible. Give each component a clear job, make its interfaces understandable, and keep unnecessary complexity out of the way. There is already enough to get right in a cryptosystem; every extra moving part needs a reason to be there.

Secure system design principles guided the entire process and helped me bring these ideas together. Separation of responsibilities, least privilege, explicit trust boundaries, distinct key uses and deliberate failure handling gave the work its overall shape. I want someone looking at COLDSTEEL to understand what each piece does, what it trusts and what happens when something goes wrong.

The reasons below explain my thinking. Correctness and cryptographic strength still need their own evidence.

## The name

I chose the name COLDSTEEL because I wanted something precise, restrained and durable. I wanted the same qualities in the specification, interfaces and implementation: something lean, clean and extensible, built with care. The name reflects that design intent; security claims still need independent evidence.

## A defined boundary around the primitive

The block primitive has a defined job: transform a block under a key. I kept key establishment, authorization, credential handling, storage and transport in separate services. I want to be able to inspect one part without having to untangle the entire system.

Key setup and the keyed round function still belong to the primitive. The control plane supplies authorized key material and manages its lifecycle. Authentication and storage formats have their own layers. Keeping those jobs clear makes implementation and review easier to follow.

## Modular services with explicit contracts

Part of the inspiration came from my experience building things in containers. That work gets you thinking about components with a clear purpose, defined interfaces and their own lifecycle, then figuring out how they fit together. That way of thinking carried over into COLDSTEEL's modular architecture.

I gave key establishment, credential handling, authenticated storage, optional privacy wrapping and execution backends their own interfaces and state ownership. Each part should have a defined place to keep its state, a clear way to report failure, and behavior I can test and maintain.

An interchangeable backend still has to preserve the profile, record bytes and verification behavior. Changing the primitive or authenticated format needs an explicit version and compatibility decision. Those boundaries also need real enforcement: organizing code into modules does not isolate secrets from a compromised process or host.

## The alternating unbalanced Feistel structure

I chose an alternating UFN because it gives me unequal branch widths and a straightforward way to implement reversible rounds. The current block starts with 48-bit and 80-bit branches; the swap alternates their positions. The round function supplies the width required by the branch receiving the XOR.

During decryption, the Feistel update recovers the previous branches by recomputing the forward round function and reversing the XOR and swap. I can use the same forward KMAC256 operation in both directions. That describes how the implemented rounds reverse.

The split and 64-round count belong to the fixed experimental profile. This rationale does not establish that the UFN is stronger than a balanced Feistel network or an SPN, or that this round count has a validated security margin. Those are design-specific review questions.

## A library-supplied keyed function and explicit domains

I used the library's KMAC256 implementation as the keyed component in the round function. That gave me an established component to build around. The primitive derives one operative function key, then identifies round uses through the descriptor, round number and branch widths in the input. It does not store 64 independent round keys.

I also wanted key uses to be explicit. Authentication and CTR roots have different derivation labels, and file/sector context identifies the intended operation. That makes the use of key material visible and testable. The labels do not add entropy to the original root or make the complete custom construction inherit a standardized cipher's security status.

## Authenticated context and controlled output release

I want a record checked together with the context it belongs to. For sectors, that includes the volume, logical address, generation and size. For files, it includes the header, record index, expected length and completion information. Those details belong in the authenticated format.

Output release has rules too. File destinations are published after whole-file verification; batch sector opens return their ordered plaintext list after every requested sector verifies. Candidate plaintext and temporary files still need appropriate handling. Trusted generation state, durable disk transactions and uncertain crash outcomes remain separate integration responsibilities.

## Established services around the experimental engine

I used existing library mechanisms for TLS, identity authentication and secretstream wrapping in the key-establishment and privacy prototypes. Keeping those services separate lets me review their policies and dependencies without changing the UFN's block definition.

Peer provisioning, wrapping-key custody, recovery and administrative policy still need careful attention. Padding and obfs4 have stated exposure limits. An established component still needs a sound configuration and a reviewed place in the overall system.

## Consistent behavior across execution backends

Switching between Python, native CPU and GPU paths must preserve the authenticated encodings. Worker state and queues have explicit ownership and bounds, and the GPU coordinator has one calling owner. An explicitly selected accelerator reports its failure rather than silently retrying on another backend.

I want predictable behavior when work runs in parallel and when something fails. Performance work has to preserve those rules. The separate masked-hardware prototype has its own physical validation obligations.

*Backend equivalence and functional tests do not establish side-channel protection or production approval.*

The [concept guide](how-coldsteel-works.md) explains the operations in sequence. This rationale explains why I organized them this way; the remaining review and deployment gates are recorded with the applicable release snapshot.

The [implementation specification](implementation-specification.md) records the exact mathematical operations and encodings behind these choices.
