import type { PermissionRecord, PermissionStore, RoleRecord } from '../models/permission';
import { requirePermissionConfig, type PermissionConfig } from '../exceptions/permissionConfigNotFound';

/**
 * Knex / @ostro/database-backed PermissionStore supporting configurable
 * table/column names and optional multi-tenant `team_id` scoping.
 */
class DatabasePermissionStore implements PermissionStore {
    protected $db: any;
    protected $config: PermissionConfig;

    constructor(db: any, config?: Partial<PermissionConfig>) {
        this.$db = db;
        this.$config = requirePermissionConfig(config);
    }

    protected table(name: string): any {
        return typeof this.$db.table === 'function' ? this.$db.table(name) : this.$db(name);
    }

    protected async executeSelect<T>(query: any): Promise<T[]> {
        const result = typeof query?.get === 'function' ? await query.get() : await query;
        if (Array.isArray(result)) {
            return result;
        }
        if (result && typeof result.toArray === 'function') {
            return result.toArray();
        }
        if (result && typeof result.all === 'function') {
            return result.all();
        }
        return [];
    }

    protected async insertAndGetId(tableName: string, payload: Record<string, any>): Promise<number | string> {
        const result = await this.table(tableName).insert(payload, 'id');
        const first = Array.isArray(result) ? result[0] : result;
        if (first && typeof first === 'object' && 'id' in first) {
            return first.id;
        }
        return first;
    }

    public async allPermissions(): Promise<PermissionRecord[]> {
        return this.executeSelect<PermissionRecord>(
            this.table(this.$config.table_names.permissions).select('*')
        );
    }

    public async createPermission(name: string, guardName: string): Promise<PermissionRecord> {
        const id = await this.insertAndGetId(this.$config.table_names.permissions, {
            name,
            guard_name: guardName,
        });
        return { id, name, guard_name: guardName };
    }

    public async allRoles(teamId: number | string | null = null): Promise<RoleRecord[]> {
        const query = this.table(this.$config.table_names.roles);
        if (this.$config.teams && teamId !== null) {
            query.where(this.$config.column_names.team_foreign_key, teamId);
        }
        return this.executeSelect<RoleRecord>(query.select('*'));
    }

    public async createRole(
        name: string,
        guardName: string,
        teamId: number | string | null = null
    ): Promise<RoleRecord> {
        const payload: Record<string, any> = { name, guard_name: guardName };
        if (this.$config.teams && teamId !== null) {
            payload[this.$config.column_names.team_foreign_key] = teamId;
        }
        const id = await this.insertAndGetId(this.$config.table_names.roles, payload);
        return { id, name, guard_name: guardName, ...(this.$config.teams ? { team_id: teamId } : {}) };
    }

    public async getRolePermissions(roleId: number | string): Promise<PermissionRecord[]> {
        const { permissions, role_has_permissions } = this.$config.table_names;
        const { permission_pivot_key, role_pivot_key } = this.$config.column_names;
        return this.executeSelect<PermissionRecord>(
            this.table(permissions)
                .join(role_has_permissions, `${permissions}.id`, '=', `${role_has_permissions}.${permission_pivot_key}`)
                .where(`${role_has_permissions}.${role_pivot_key}`, roleId)
                .select(`${permissions}.*`)
        );
    }

    public async attachPermissionToRole(roleId: number | string, permissionId: number | string): Promise<void> {
        const { role_has_permissions } = this.$config.table_names;
        const { permission_pivot_key, role_pivot_key } = this.$config.column_names;
        await this.table(role_has_permissions).insert({
            [role_pivot_key]: roleId,
            [permission_pivot_key]: permissionId,
        });
    }

    public async detachPermissionFromRole(roleId: number | string, permissionId: number | string): Promise<void> {
        const { role_has_permissions } = this.$config.table_names;
        const { permission_pivot_key, role_pivot_key } = this.$config.column_names;
        await this.table(role_has_permissions)
            .where({ [role_pivot_key]: roleId, [permission_pivot_key]: permissionId })
            .delete();
    }

    public async getModelRoles(
        modelType: string,
        modelId: number | string,
        teamId: number | string | null = null
    ): Promise<RoleRecord[]> {
        const { roles, model_has_roles } = this.$config.table_names;
        const { role_pivot_key, model_morph_key, team_foreign_key } = this.$config.column_names;
        const query = this.table(roles)
            .join(model_has_roles, `${roles}.id`, '=', `${model_has_roles}.${role_pivot_key}`)
            .where(`${model_has_roles}.model_type`, modelType)
            .where(`${model_has_roles}.${model_morph_key}`, modelId);
        if (this.$config.teams && teamId !== null) {
            query.where(`${model_has_roles}.${team_foreign_key}`, teamId);
        }
        return this.executeSelect<RoleRecord>(query.select(`${roles}.*`));
    }

    public async attachRoleToModel(
        modelType: string,
        modelId: number | string,
        roleId: number | string,
        teamId: number | string | null = null
    ): Promise<void> {
        const { model_has_roles } = this.$config.table_names;
        const { role_pivot_key, model_morph_key, team_foreign_key } = this.$config.column_names;
        const payload: Record<string, any> = {
            [role_pivot_key]: roleId,
            model_type: modelType,
            [model_morph_key]: modelId,
        };
        if (this.$config.teams && teamId !== null) {
            payload[team_foreign_key] = teamId;
        }
        await this.table(model_has_roles).insert(payload);
    }

    public async detachRoleFromModel(
        modelType: string,
        modelId: number | string,
        roleId: number | string,
        teamId: number | string | null = null
    ): Promise<void> {
        const { model_has_roles } = this.$config.table_names;
        const { role_pivot_key, model_morph_key, team_foreign_key } = this.$config.column_names;
        const where: Record<string, any> = {
            [role_pivot_key]: roleId,
            model_type: modelType,
            [model_morph_key]: modelId,
        };
        if (this.$config.teams && teamId !== null) {
            where[team_foreign_key] = teamId;
        }
        await this.table(model_has_roles).where(where).delete();
    }

    public async getModelPermissions(
        modelType: string,
        modelId: number | string,
        teamId: number | string | null = null
    ): Promise<PermissionRecord[]> {
        const { permissions, model_has_permissions } = this.$config.table_names;
        const { permission_pivot_key, model_morph_key, team_foreign_key } = this.$config.column_names;
        const query = this.table(permissions)
            .join(model_has_permissions, `${permissions}.id`, '=', `${model_has_permissions}.${permission_pivot_key}`)
            .where(`${model_has_permissions}.model_type`, modelType)
            .where(`${model_has_permissions}.${model_morph_key}`, modelId);
        if (this.$config.teams && teamId !== null) {
            query.where(`${model_has_permissions}.${team_foreign_key}`, teamId);
        }
        return this.executeSelect<PermissionRecord>(query.select(`${permissions}.*`));
    }

    public async attachPermissionToModel(
        modelType: string,
        modelId: number | string,
        permissionId: number | string,
        teamId: number | string | null = null
    ): Promise<void> {
        const { model_has_permissions } = this.$config.table_names;
        const { permission_pivot_key, model_morph_key, team_foreign_key } = this.$config.column_names;
        const payload: Record<string, any> = {
            [permission_pivot_key]: permissionId,
            model_type: modelType,
            [model_morph_key]: modelId,
        };
        if (this.$config.teams && teamId !== null) {
            payload[team_foreign_key] = teamId;
        }
        await this.table(model_has_permissions).insert(payload);
    }

    public async detachPermissionFromModel(
        modelType: string,
        modelId: number | string,
        permissionId: number | string,
        teamId: number | string | null = null
    ): Promise<void> {
        const { model_has_permissions } = this.$config.table_names;
        const { permission_pivot_key, model_morph_key, team_foreign_key } = this.$config.column_names;
        const where: Record<string, any> = {
            [permission_pivot_key]: permissionId,
            model_type: modelType,
            [model_morph_key]: modelId,
        };
        if (this.$config.teams && teamId !== null) {
            where[team_foreign_key] = teamId;
        }
        await this.table(model_has_permissions).where(where).delete();
    }
}

export default DatabasePermissionStore;
