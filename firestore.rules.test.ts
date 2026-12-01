// Security Rules Behavioral Test Plan (Documentation & Verification Cases)
// Target rules file: firestore.rules

export interface SecurityRuleTestCase {
  id: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  actor: 'anonymous' | 'unverified' | 'owner' | 'otherUser';
  expected: 'ALLOW' | 'DENY';
  reason: string;
}

export const FIRESTORE_RULE_TEST_MATRIX: SecurityRuleTestCase[] = [
  {
    id: 'anon_read_record',
    operation: 'get',
    path: '/users/userA/lab_records/rec1',
    actor: 'anonymous',
    expected: 'DENY',
    reason: 'Unauthenticated users must never read lab records.',
  },
  {
    id: 'unverified_create_record',
    operation: 'create',
    path: '/users/userA/lab_records/rec1',
    actor: 'unverified',
    expected: 'DENY',
    reason: 'Email verification is mandatory for write access.',
  },
  {
    id: 'other_user_list_records',
    operation: 'list',
    path: '/users/userA/lab_records',
    actor: 'otherUser',
    expected: 'DENY',
    reason: 'Cross-tenant read/list across different UIDs is forbidden.',
  },
  {
    id: 'owner_create_valid_record',
    operation: 'create',
    path: '/users/userA/lab_records/rec1',
    actor: 'owner',
    expected: 'ALLOW',
    reason: 'Owner creating schema-valid record with syncedAt == request.time succeeds.',
  },
  {
    id: 'owner_create_oversized_record',
    operation: 'create',
    path: '/users/userA/lab_records/rec2',
    actor: 'owner',
    expected: 'DENY',
    reason: 'String size bounds and durasiMenit <= 43200 must reject oversized payloads.',
  },
  {
    id: 'owner_update_immutable_userId',
    operation: 'update',
    path: '/users/userA/lab_records/rec1',
    actor: 'owner',
    expected: 'DENY',
    reason: 'Immutable fields id, userId, createdAt, createdBy cannot be modified.',
  },
  {
    id: 'owner_delete_settings_denied',
    operation: 'delete',
    path: '/users/userA/lab_settings/current',
    actor: 'owner',
    expected: 'DENY',
    reason: 'System settings document cannot be deleted.',
  },
  {
    id: 'owner_update_tcm_4320',
    operation: 'create',
    path: '/users/userA/lab_rules/tcm',
    actor: 'owner',
    expected: 'ALLOW',
    reason: 'TCM rule with standardMinutes 4320 (<= 43200) is permitted.',
  },
];
