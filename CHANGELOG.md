# Changelog

## 2.0.0 (2026-12)

**Breaking: Spring is now an optional dependency.** See README "Upgrading from 1.x".

- 1.x declared `spring-boot-starter-web` and `spring-boot-starter-aop` 3.2.0 as compile dependencies. Apps without their own Spring Boot version management (plain Java, non-Boot Spring MVC, WARs) received Spring Boot 3.2.0, Spring Framework 6.1.1, embedded Tomcat 10.1.16 and logback 1.4.11, versions with published security advisories and no upstream support. Apps with a Spring Boot parent, an imported BOM or their own newer starters got their own versions.
- 2.0.0 declares the Spring modules the code uses (`spring-boot-autoconfigure`, `spring-webmvc`, `spring-aop`, `aspectjweaver`) as optional and the servlet API as provided. Runtime dependencies passed on to apps: `jackson-databind` and `slf4j-api` only.
- Supported: Spring Boot 3.5.x and 4.0.x, 4.1.x, 4.2.x; Java 17+. CI builds and tests on each line and runs the jar inside consumer apps of each line (Maven and Gradle).
- Auto-configuration: the filter, required-scope resolver and scope aspect register only in a servlet (Spring MVC) app; the HTTP clients register in any Spring Boot app.
- Fails closed: in a servlet app without AspectJ, startup stops with a message naming `spring-boot-starter-aop` (Boot 3.5) or `spring-boot-starter-aspectj` (Boot 4.x), because `@RequireScope` endpoints would otherwise accept a token of any scope.
- No change to the AgentAdmit API calls, scopes, or token handling.

Releases before 2.0.0: see the GitHub releases page.
