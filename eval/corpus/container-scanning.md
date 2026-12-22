# Container image scanning

Every container image is scanned with Trivy in CI. The build fails if the image has a critical vulnerability for which a fix is available.

Base images must be distroless or the approved minimal images. Images are rebuilt weekly so they pick up base-image patches even when the application code has not changed.
