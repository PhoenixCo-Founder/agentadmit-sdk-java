# Consumer smoke tests

Small apps that depend on the SDK jar the way an integrator does (the jar built
once on the compile line and installed to the local Maven repository), run by
`.github/workflows/ci.yml` job `consumer-smoke`:

- `boot/`: a Spring Boot servlet app. Spring Boot version, AOP starter name and
  `expect.aspectj` come from `-D` properties, so one project covers Boot 3.5 and
  Boot 4.x, with and without AspectJ.
  - With AspectJ: `@RequireScope` answers 401 without a token, 200 with a token
    that holds the scope, 403 with one that does not (introspection is a stub bean).
  - Without AspectJ (`-Daop.starter.skip=true -Dexpect.aspectj=false`): startup
    must fail and name the starter to add.
- `plain/`: plain Java, no Spring. Uses the HTTP clients and asserts that no
  Spring, Tomcat or logback class is on the classpath.

Not part of the published artifact.
