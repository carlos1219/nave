# Contribuir a NAVE

Las reglas de ingeniería y de seguridad que no se negocian están en [`CLAUDE.md`](CLAUDE.md); léelas antes de proponer cambios.

1. Abre un issue para cambios grandes antes de escribir código.
2. Rama desde `main`, un cambio lógico por commit, [Conventional Commits](https://www.conventionalcommits.org/) en inglés.
3. Todo cambio lleva tests; la CI (lint, tipos estrictos, tests, import-linter, autoescaneo) debe pasar.
4. Las decisiones de arquitectura nuevas se documentan como ADR en `docs/adr/`.
5. Vulnerabilidades: no abras un issue público, sigue [`SECURITY.md`](SECURITY.md).
