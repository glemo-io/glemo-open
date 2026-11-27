# Governance

## Maintainer

The project is maintained by Glemo S.A.S. The maintainer of record is [@DavidZapataOh](https://github.com/DavidZapataOh), who reviews and merges changes, publishes releases, and decides disputes. More maintainers are added by the existing maintainers, in writing, in this file.

## Decisions

Day-to-day changes follow the process in [CONTRIBUTING.md](CONTRIBUTING.md): a pull request, passing CI, and approval from a maintainer who did not write it, once there is more than one maintainer.

## Changing the profile

The receipt profile is the normative text that implementations, including the code in this repository, must follow. A change to it goes through these steps:

1. Open an issue that states the problem, the proposed text, and whether the change is additive (see below).
2. Leave the proposal open for comments for at least 14 days.
3. Submit a pull request that carries, together: the normative text, conformance vectors for every new rule (at least one accepting and one rejecting case), and the change to the reference verifier that makes them pass.
4. A maintainer approves and merges. Editorial fixes that change no requirement skip steps 1 and 2.

## Additive forever

Once published, nothing in the profile changes meaning or disappears. Concretely:

- A profile version, claim name, algorithm identifier, error code or vector identifier, once published, keeps its meaning permanently.
- Changes add: new optional claims, new algorithm identifiers, new error codes, new vectors. They never remove, rename, reinterpret or tighten what exists.
- A published conformance vector is never edited or deleted. If a vector is wrong, a new vector supersedes it and the old one is marked as superseded, so that implementations that relied on it can still be understood.
- A mistake in the profile is corrected by adding a new element and deprecating the old one, never by rewriting it. A deprecated element stays valid and verifiable forever.

A proposal that cannot be expressed this way is rejected, or ships as a new profile identifier alongside the existing one.
