# Artifact Engine profiles

Detection profiles for [Artifact Engine](https://github.com/MarcBernaldo/Artifact-Engine).
They belong in its `src/artifact_engine/data/profiles/`; until they ship there, copy both files
in. Without them a Linux collection is not detected, and a Windows one is, but named after its
whole archive.

There are none for macOS and FreeBSD: a profile there can only be for Windows or Linux. With
these, a collection of either is taken for a Linux one named after its folder, and only what both
share is read.

`tests/contract.py` runs on every push: it takes a real collection of each system, detects it
with these profiles and a pinned version of the engine, and for Linux runs the engine's own
handlers over it. A live capture nothing reads has to be listed there by name.
