<?php
/**
 * Values the finding's parts share (1.86): permissions, labels and the last recheck's result. Expects: $finding, $values.
 */
// Each action by its own permission (1.40); the routes check them again.
$canTriage = can('findings.triage');
$isAdmin = can('findings.due');
$editable = $finding['status'] !== 'resolved' && (int) $finding['client_archived'] !== 1;
$verifyResult = is_string($finding['verify_summary'] ?? null) ? (json_decode($finding['verify_summary'], true)['verify_result'] ?? null) : null;
$values = ($values ?? []) + ['status' => '', 'note' => ''];
$eventLabels = [
    'opened' => __('First seen'), 'resolved' => __('Resolved automatically'), 'reopened' => __('Seen again (reopened)'),
    'evidence_changed' => __('Reopened: evidence changed'), 'version_changed' => __('Version changed, decision kept'), 'severity_changed' => __('Grade changed'), 'alerted' => __('Alert sent'),
    'triaged_accepted' => __('Marked as accepted risk'), 'triaged_false_positive' => __('Marked as false positive'), 'triaged_open' => __('Reopened by a user'),
    'assigned' => __('Assigned'), 'unassigned' => __('Unassigned'), 'due_changed' => __('Due date changed'),
    'verify_requested' => __('Recheck requested'), 'verified' => __('Recheck finished'), 'itflow_ticket' => __('ITFlow ticket'),
];
