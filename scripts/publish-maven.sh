#!/usr/bin/env bash
# Publish network.conet:chat to the in-repo Maven layout (./maven), served over
# https://raw.githubusercontent.com/CoNET-project/chat-sdk-android/main/maven
# Extra arguments go to gradle. There is one formal build chain: no build property changes the artifact.
set -euo pipefail
cd "$(dirname "$0")/.."

GRADLE_ARGS=("$@")
# Before anything is published: build the release AAR and POM that the publish step uses, and refuse any testFixtures variant or product.
./gradlew --no-daemon :chat:assembleRelease :chat:generatePomFileForReleasePublication ${GRADLE_ARGS[@]+"${GRADLE_ARGS[@]}"}
python3 -I scripts/check-release-no-testfixtures.py "$(ls chat/build/outputs/aar/*release*.aar | head -1)" chat/build/publications/release/pom-default.xml
./gradlew --no-daemon :chat:testDebugUnitTest :chat:publishReleasePublicationToRepoMavenRepository ${GRADLE_ARGS[@]+"${GRADLE_ARGS[@]}"}

# The version is the one the build computes, read from gradle itself.
VERSION="$(./gradlew -q --no-daemon :chat:properties ${GRADLE_ARGS[@]+"${GRADLE_ARGS[@]}"} | sed -n 's/^version: //p' | head -1)"
test -n "${VERSION}" || { echo "cannot read the version from gradle" >&2; exit 1; }
OUT="maven/network/conet/chat/${VERSION}"
test -f "${OUT}/chat-${VERSION}.aar" || { echo "missing ${OUT}/chat-${VERSION}.aar" >&2; exit 1; }
test -f "${OUT}/chat-${VERSION}.pom" || { echo "missing ${OUT}/chat-${VERSION}.pom" >&2; exit 1; }
# The module metadata is written by the publish step, so the whole published folder is checked as well (AAR, POM, module).
python3 -I scripts/check-release-no-testfixtures.py "${OUT}"
echo "published network.conet:chat:${VERSION} -> ${OUT}"
echo "Next: review ${OUT}, then git add and commit (no push)"
