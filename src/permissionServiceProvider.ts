import fs from 'node:fs';
import path from 'node:path';
import ServiceProvider from '@ostro/support/serviceProvider';
import PermissionRegistrar, { InMemoryPermissionStore } from './permissionRegistrar';
import DatabasePermissionStore from './stores/databasePermissionStore';
import StartPermission from './middleware/startPermission';
import PermissionCommands from './commands/permissionCommands';
import CreateRoleCommand from './console/createRoleCommand';
import CreatePermissionCommand from './console/createPermissionCommand';
import CacheResetCommand from './console/cacheResetCommand';
import ShowCommand from './console/showCommand';
import Role from './models/role';
import Permission from './models/permission';
import Guard from './guard';
import { requirePermissionConfig } from './exceptions/permissionConfigNotFound';

/**
 * Class PermissionServiceProvider.
 */
class PermissionServiceProvider extends ServiceProvider {
    declare public $app: any;

    protected static readonly MIGRATION_STUBS = [
        'create_permissions_table',
        'create_roles_table',
        'create_model_has_permissions_table',
        'create_model_has_roles_table',
        'create_role_has_permissions_table',
    ] as const;

    /**
     * Register PermissionRegistrar, StartPermission middleware, and PermissionCommands singletons.
     */
    public register(): void {
        this.$app.singleton('permission', ($app: any) => {
            const config = requirePermissionConfig($app['config']?.get?.('permission'));
            const defaultGuard = config.default_guard || Guard.getDefaultName($app);
            if (defaultGuard) {
                Guard.setDefaultName(defaultGuard);
            }
            const cache = $app['cache'] || null;
            const events = $app['events'] || null;
            const store =
                $app['permission.store'] ||
                ($app['db'] ? new DatabasePermissionStore($app['db'], config) : new InMemoryPermissionStore());
            const registrar = new PermissionRegistrar(store, cache, config, events);
            if (defaultGuard) {
                registrar.setDefaultGuardName(defaultGuard);
            }
            return registrar;
        });

        this.$app.singleton('permission.middleware', ($app: any) => {
            return new StartPermission($app);
        });

        this.$app.singleton('permission.commands', ($app: any) => {
            return new PermissionCommands($app['permission']);
        });

        this.$app.singleton('command.permission.create-role', ($app: any) => new CreateRoleCommand($app));
        this.$app.singleton('command.permission.create-permission', ($app: any) => new CreatePermissionCommand($app));
        this.$app.singleton('command.permission.cache-reset', ($app: any) => new CacheResetCommand($app));
        this.$app.singleton('command.permission.show', ($app: any) => new ShowCommand($app));

        if (typeof (this as any).commands === 'function') {
            this.commands([
                'command.permission.create-role',
                'command.permission.create-permission',
                'command.permission.cache-reset',
                'command.permission.show',
            ]);
        }
    }

    /**
     * Register publishable assets, bind default registrar on Role & Permission models,
     * and hook permission checks into @ostro/auth Gate when config/permission is published.
     */
    public boot(): void {
        if (typeof (this as any).publishes === 'function') {
            const basePath =
                typeof this.$app?.basePath === 'function' ? this.$app.basePath() : process.cwd();
            const ext = this.isTypeScript() ? 'ts' : 'js';
            const stubsDir = path.join(__dirname, 'stubs');

            (this as any).publishes(
                {
                    [path.join(stubsDir, `permission.config.${ext}.stub`)]: path.join(
                        basePath,
                        `config/permission.${ext}`
                    ),
                },
                'permission-config'
            );

            const baseTime = Date.now();
            const migrationPaths: Record<string, string> = {};
            PermissionServiceProvider.MIGRATION_STUBS.forEach((name, index) => {
                migrationPaths[path.join(stubsDir, `${name}.${ext}.stub`)] = this.resolveMigrationPath(
                    basePath,
                    name,
                    ext,
                    new Date(baseTime + index * 1000)
                );
            });

            (this as any).publishes(migrationPaths, 'permission-migrations');
        }

        if (!this.$app['config']?.get?.('permission')) {
            return;
        }

        const registrar = this.$app['permission'];
        if (registrar) {
            Role.setRegistrar(registrar);
            Permission.setRegistrar(registrar);
        }
        const gate = this.$app['gate'];
        if (registrar && gate) {
            registrar.registerPermissions(gate);
        }
    }

    /**
     * Determine if the application is using TypeScript.
     * Mirrors `@ostro/console` (`Command.isTypeScript`) and `@ostro/database` (`MigrationCreator.isTypeScript`).
     */
    protected isTypeScript(): boolean {
        if (!this.$app) {
            return false;
        }
        try {
            if (this.$app['config']) {
                const configVal =
                    typeof this.$app['config'].get === 'function'
                        ? this.$app['config'].get('app.typescript')
                        : this.$app['config']['app.typescript'];
                if (typeof configVal === 'boolean') {
                    return configVal;
                }
            }
        } catch {
            // fallback to filesystem detection
        }
        if (typeof this.$app?.basePath !== 'function') {
            return false;
        }
        try {
            const basePath = this.$app.basePath();
            return (
                fs.existsSync(path.join(basePath, 'tsconfig.json')) ||
                fs.existsSync(path.join(basePath, 'tsconfig.build.json')) ||
                fs.existsSync(path.join(basePath, 'app.ts'))
            );
        } catch {
            return false;
        }
    }

    /**
     * Resolve a timestamped migration path (`YYYY_MM_DD_HHMMSS_<migrationName>.<ext>`),
     * reusing an already-published `*_<migrationName>.<ext>` file if present.
     */
    protected resolveMigrationPath(
        basePath: string,
        migrationName: string,
        ext: string,
        date: Date = new Date()
    ): string {
        const migrationsDir = path.join(basePath, 'database/migrations');
        const suffix = `_${migrationName}.${ext}`;
        if (fs.existsSync(migrationsDir)) {
            const existing = fs
                .readdirSync(migrationsDir)
                .find((file) => file.endsWith(suffix));
            if (existing) {
                return path.join(migrationsDir, existing);
            }
        }
        const pad = (n: number) => String(n).padStart(2, '0');
        const timestamp = `${date.getFullYear()}_${pad(date.getMonth() + 1)}_${pad(date.getDate())}_${pad(
            date.getHours()
        )}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
        return path.join(migrationsDir, `${timestamp}${suffix}`);
    }
}

export default PermissionServiceProvider;
