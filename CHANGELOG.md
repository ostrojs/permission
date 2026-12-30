# Changelog

All notable changes to **@ostro/permission** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.1] - 2026-12-30

### Changed
- Split the combined permission migration stub into 5 individual OstroJS `Migration` class stubs (`create_permissions_table`, `create_roles_table`, `create_model_has_permissions_table`, `create_model_has_roles_table`, `create_role_has_permissions_table`) for both TypeScript and JavaScript, published with sequential `+1s` timestamps in foreign-key dependency order and reused idempotently on re-publish.
- Aligned `PermissionServiceProvider.isTypeScript()` with `@ostro/console`, `@ostro/database`, and `@ostro/foundation` (config boolean + filesystem fallback).
- Defaulted `CreatePermissionTables.up()` and `down()` to `@ostro/support/facades/schema`.

### Fixed
- Fixed `DatabasePermissionStore` compatibility with `@ostro/database` QueryBuilder by executing `.get()` on builders (with fallback for Knex/Collection wrappers) and extracting inserted IDs across SQLite, MySQL, and PostgreSQL (`[{ id }]` and `[id]`).

## [2.0.0] - 2026-12-30

### Added
- Initial release of **@ostro/permission** with Laravel / Spatie Permission v8-style Roles & Permissions for OstroJS.
- `HasRoles` trait for `implement(Authenticatable, HasRoles)` supporting direct permissions, role-based permissions, multi-guard `$guardName`, wildcards, teams/multi-tenancy, and `@ostro/auth` `Gate` integration.
- `Role` and `Permission` models with zero-boilerplate static API (`create`, `findByName`, `findById`, `findOrCreate`), `PermissionRegistrar` with caching, `DatabasePermissionStore`, and `InMemoryPermissionStore`.
- `StartPermission`, `RoleMiddleware`, `PermissionMiddleware`, and `RoleOrPermissionMiddleware` (with `static using(...)` helpers).
- `PermissionServiceProvider` with `package:publish` stubs for `config/permission.ts` and `database/migrations/create_permission_tables.ts`.
- Strict exception classes extending `@ostro/contracts/permission/*` (`UnauthorizedException`, `PermissionConfigNotFound`, `RoleDoesNotExist`, `PermissionDoesNotExist`, `RoleAlreadyExists`, `PermissionAlreadyExists`, `GuardDoesNotMatch`).
- Opt-in events (`RoleAttachedEvent`, `RoleDetachedEvent`, `PermissionAttachedEvent`, `PermissionDetachedEvent`), `WildcardPermission`, `PermissionFacade`, `PermissionCommands`, and `createViewHelpers`.
- Open-source community documentation (`README.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `LICENSE.md`, `CHANGELOG.md`).
