import Config from '@ostro/support/facades/config';
import Schema from '@ostro/support/facades/schema';
import { requirePermissionConfig, type PermissionConfig } from '../exceptions/permissionConfigNotFound';

/**
 * Migration creating the 5 standard Roles & Permissions RBAC tables (with optional `teams` support).
 * Reads `config('permission')` automatically via `@ostro/support/facades/config` when no config is passed.
 * Throws `PermissionConfigNotFound` if the permission config has not been published.
 */
class CreatePermissionTables {
    protected $config: PermissionConfig;

    constructor(config?: Partial<PermissionConfig>) {
        let resolved = config;
        if (!resolved) {
            try {
                resolved = Config.get('permission');
            } catch {
                resolved = undefined;
            }
        }
        this.$config = requirePermissionConfig(resolved);
    }

    public async up(schema: any = Schema): Promise<void> {
        const { permissions, roles, role_has_permissions, model_has_roles, model_has_permissions } =
            this.$config.table_names;
        const { role_pivot_key, permission_pivot_key, model_morph_key, team_foreign_key } =
            this.$config.column_names;
        const teams = this.$config.teams;

        await schema.create(permissions, (table: any) => {
            table.increments('id');
            table.string('name');
            table.string('guard_name');
            table.timestamps(true, true);
            table.unique(['name', 'guard_name']);
        });

        await schema.create(roles, (table: any) => {
            table.increments('id');
            if (teams) {
                table.bigInteger(team_foreign_key).unsigned().nullable();
            }
            table.string('name');
            table.string('guard_name');
            table.timestamps(true, true);
            table.unique(teams ? [team_foreign_key, 'name', 'guard_name'] : ['name', 'guard_name']);
        });

        await schema.create(role_has_permissions, (table: any) => {
            table.integer(permission_pivot_key).unsigned();
            table.integer(role_pivot_key).unsigned();
            table.primary([permission_pivot_key, role_pivot_key]);
        });

        await schema.create(model_has_roles, (table: any) => {
            table.integer(role_pivot_key).unsigned();
            table.string('model_type');
            table.bigInteger(model_morph_key).unsigned();
            if (teams) {
                table.bigInteger(team_foreign_key).unsigned();
                table.primary([team_foreign_key, role_pivot_key, model_morph_key, 'model_type']);
            } else {
                table.primary([role_pivot_key, model_morph_key, 'model_type']);
            }
        });

        await schema.create(model_has_permissions, (table: any) => {
            table.integer(permission_pivot_key).unsigned();
            table.string('model_type');
            table.bigInteger(model_morph_key).unsigned();
            if (teams) {
                table.bigInteger(team_foreign_key).unsigned();
                table.primary([team_foreign_key, permission_pivot_key, model_morph_key, 'model_type']);
            } else {
                table.primary([permission_pivot_key, model_morph_key, 'model_type']);
            }
        });
    }

    public async down(schema: any = Schema): Promise<void> {
        const { permissions, roles, role_has_permissions, model_has_roles, model_has_permissions } =
            this.$config.table_names;
        await schema.dropIfExists(model_has_permissions);
        await schema.dropIfExists(model_has_roles);
        await schema.dropIfExists(role_has_permissions);
        await schema.dropIfExists(roles);
        await schema.dropIfExists(permissions);
    }
}

export default CreatePermissionTables;
