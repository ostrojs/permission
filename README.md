# @ostro/permission

Laravel / Spatie Permission v8-style Roles and Permissions (RBAC) for **OstroJS 2.x**, seamlessly integrated with `@ostro/auth` Gates, Policies, and `@ostro/contracts` exception contracts.

## Installation

```bash
npm install @ostro/permission
```

1. Register `PermissionServiceProvider` in `config/app.ts`:

```ts
import permissionServiceProvider from '@ostro/permission/permissionServiceProvider';

providers: [
    // ...
    permissionServiceProvider,
],
```

2. Publish the configuration and migration files:

```bash
npx ts-node assistant package:publish --provider="PermissionServiceProvider"
```

This publishes:
- `config/permission.ts`
- `database/migrations/YYYY_MM_DD_HHMMSS_create_permissions_table.ts`
- `database/migrations/YYYY_MM_DD_HHMMSS_create_roles_table.ts`
- `database/migrations/YYYY_MM_DD_HHMMSS_create_model_has_permissions_table.ts`
- `database/migrations/YYYY_MM_DD_HHMMSS_create_model_has_roles_table.ts`
- `database/migrations/YYYY_MM_DD_HHMMSS_create_role_has_permissions_table.ts`

3. Add `HasRoles` to your `User` model using `@ostro/support/function`'s `implement()`:

```ts
import Authenticatable from '@ostro/foundation/auth/user';
import { implement } from '@ostro/support/function';
import { HasRoles } from '@ostro/permission';

class User extends implement(Authenticatable, HasRoles) {
    public $guardName: string[] = ['web', 'api'];
}
```

4. Register the middleware in `app/http/kernel.ts`:

```ts
import authorize from '@ostro/auth/middleware/authorize';
import {
    StartPermission,
    RoleMiddleware,
    PermissionMiddleware,
    RoleOrPermissionMiddleware,
} from '@ostro/permission';

public override $defaultMiddlewares = [
    // ...
    startAuth,
    StartPermission,
];

public override $namedMiddlewares = {
    // ...
    'can': authorize,
    'role': RoleMiddleware,
    'permission': PermissionMiddleware,
    'role_or_permission': RoleOrPermissionMiddleware,
};
```

## Basic Usage

```ts
import { Role, Permission } from '@ostro/permission';

await Permission.create({ name: 'posts.edit' });
const editor = await Role.create({ name: 'editor' });
await editor.givePermissionTo('posts.edit');

await user.assignRole('editor');
await user.hasRole('editor');              // true
await user.hasPermissionTo('posts.edit');  // true
await user.can('posts.edit');              // true
```

## Route Middleware

```ts
route.middleware('role:admin|super-admin').get('/admin', [AdminController, 'panel']);
route.middleware('permission:posts.publish').get('/posts/:id/publish', [PostController, 'publish']);
route.middleware('role_or_permission:admin|posts.publish').get('/moderator', [AdminController, 'moderator']);
route.middleware('can:view-analytics').get('/analytics', [AdminController, 'analytics']);

// Multi-guard (e.g. 'api' guard)
route.middleware('permission:api.posts.read,api').get('/api/posts', [AdminController, 'apiPosts']);
```

## Custom Exception Handling

All `@ostro/permission` exceptions extend base contract classes in `@ostro/contracts/permission/*` so you can match them cleanly with `instanceof` in `app/exceptions/handler.ts`:

```ts
import UnauthorizedException from '@ostro/contracts/permission/unauthorizedException';
import AuthorizationException from '@ostro/contracts/auth/access/authorizationException';
```

## Contributing

Please see [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md) for details.

## Changelog

Please see [CHANGELOG.md](CHANGELOG.md) for recent changes.

## License

The MIT License (MIT). Please see [LICENSE.md](LICENSE.md) for more information.

## Multi-guard roles and permissions

A role or permission can be scoped to a guard by using the `guard` field and the guard-qualified name in middleware. The `HasRoles` mixin keeps role checks on the user model, while `RoleMiddleware` and `PermissionMiddleware` protect routes.

```ts
await user.assignRole('editor', 'api');
await user.hasRole('editor', 'api');
await user.givePermissionTo('posts.read', 'api');
await user.hasPermissionTo('posts.read', 'api');

route.middleware('permission:api.posts.read,api')
    .get('/api/posts', [PostsController, 'index']);
```

Use `role_or_permission` when either a role or a permission should authorize the request. Keep guard names explicit when the same user can authenticate through more than one guard.

## Exception types

Permission failures use the contracts exported by `@ostro/contracts`. Catch the contract type in the application exception handler instead of matching an error message.

