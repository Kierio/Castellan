CREATE TABLE `alert` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`source` text NOT NULL,
	`externalId` text NOT NULL,
	`kind` text NOT NULL,
	`title` text NOT NULL,
	`severity` integer NOT NULL,
	`category` text,
	`entity` text,
	`sourceStatus` text,
	`url` text,
	`detail` text,
	`firstSeen` integer NOT NULL,
	`lastUpdated` integer NOT NULL,
	`triage` text DEFAULT 'new' NOT NULL,
	`resolution` text,
	`assignee` text,
	`notes` text,
	`triagedAt` integer,
	`triagedBy` text,
	`incidentId` integer,
	`notifiedAt` integer,
	FOREIGN KEY (`incidentId`) REFERENCES `incident`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `alert_source_idx` ON `alert` (`source`,`externalId`);--> statement-breakpoint
CREATE INDEX `alert_triage_idx` ON `alert` (`triage`);--> statement-breakpoint
CREATE TABLE `asset` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`key` text NOT NULL,
	`hostname` text NOT NULL,
	`fqdn` text,
	`ip` text,
	`mac` text,
	`os` text,
	`type` text DEFAULT 'other' NOT NULL,
	`criticality` text DEFAULT 'normal' NOT NULL,
	`owner` text,
	`notes` text,
	`tenableId` text,
	`tenableSeenAt` integer,
	`defenderId` text,
	`defenderSeenAt` integer,
	`auvikId` text,
	`auvikSeenAt` integer,
	`azureId` text,
	`azureSeenAt` integer
);
--> statement-breakpoint
CREATE UNIQUE INDEX `asset_key_idx` ON `asset` (`key`);--> statement-breakpoint
CREATE TABLE `audit_log` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`at` integer NOT NULL,
	`actor` text NOT NULL,
	`action` text NOT NULL,
	`target` text,
	`detail` text
);
--> statement-breakpoint
CREATE INDEX `audit_at_idx` ON `audit_log` (`at`);--> statement-breakpoint
CREATE TABLE `auth_flow` (
	`state` text PRIMARY KEY NOT NULL,
	`codeVerifier` text NOT NULL,
	`nonce` text NOT NULL,
	`returnTo` text NOT NULL,
	`createdAt` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `connector_state` (
	`id` text PRIMARY KEY NOT NULL,
	`mode` text NOT NULL,
	`lastStatus` text DEFAULT 'never' NOT NULL,
	`lastError` text,
	`lastRunAt` integer,
	`lastSuccessAt` integer,
	`nextRunAt` integer,
	`leaseUntil` integer,
	`cursor` text
);
--> statement-breakpoint
CREATE TABLE `control` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`frameworkSlug` text NOT NULL,
	`ref` text NOT NULL,
	`title` text NOT NULL,
	`grp` text NOT NULL,
	`sort` integer NOT NULL,
	`status` text DEFAULT 'not_started' NOT NULL,
	`owner` text,
	`evidence` text,
	`notes` text,
	`reviewedAt` integer,
	`updatedBy` text,
	FOREIGN KEY (`frameworkSlug`) REFERENCES `framework`(`slug`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `control_ref_idx` ON `control` (`frameworkSlug`,`ref`);--> statement-breakpoint
CREATE TABLE `exception` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`vulnerabilityId` integer NOT NULL,
	`assetId` integer,
	`justification` text NOT NULL,
	`approver` text NOT NULL,
	`expiresAt` integer NOT NULL,
	`riskId` integer,
	`createdAt` integer NOT NULL,
	`createdBy` text NOT NULL,
	`revokedAt` integer,
	FOREIGN KEY (`vulnerabilityId`) REFERENCES `vulnerability`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`assetId`) REFERENCES `asset`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `finding` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`vulnerabilityId` integer NOT NULL,
	`assetId` integer NOT NULL,
	`port` integer DEFAULT 0 NOT NULL,
	`protocol` text DEFAULT 'tcp' NOT NULL,
	`state` text NOT NULL,
	`firstSeen` integer NOT NULL,
	`lastSeen` integer NOT NULL,
	`fixedAt` integer,
	FOREIGN KEY (`vulnerabilityId`) REFERENCES `vulnerability`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`assetId`) REFERENCES `asset`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `finding_key_idx` ON `finding` (`vulnerabilityId`,`assetId`,`port`,`protocol`);--> statement-breakpoint
CREATE INDEX `finding_asset_idx` ON `finding` (`assetId`);--> statement-breakpoint
CREATE INDEX `finding_state_idx` ON `finding` (`state`);--> statement-breakpoint
CREATE TABLE `framework` (
	`slug` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`version` text NOT NULL,
	`description` text NOT NULL,
	`sort` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `incident_event` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`incidentId` integer NOT NULL,
	`at` integer NOT NULL,
	`author` text NOT NULL,
	`kind` text NOT NULL,
	`note` text NOT NULL,
	FOREIGN KEY (`incidentId`) REFERENCES `incident`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `incident_event_incident_idx` ON `incident_event` (`incidentId`);--> statement-breakpoint
CREATE TABLE `incident` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`ref` text NOT NULL,
	`title` text NOT NULL,
	`severity` integer NOT NULL,
	`type` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`lead` text NOT NULL,
	`openedAt` integer NOT NULL,
	`closedAt` integer,
	`summary` text,
	`rootCause` text,
	`lessons` text,
	`playbookSlug` text,
	`playbookProgress` text NOT NULL,
	`isSample` integer DEFAULT false NOT NULL
);
--> statement-breakpoint
CREATE TABLE `kev_entry` (
	`cve` text PRIMARY KEY NOT NULL,
	`vendor` text,
	`product` text,
	`name` text,
	`dateAdded` text,
	`dueDate` text,
	`ransomware` integer DEFAULT false NOT NULL
);
--> statement-breakpoint
CREATE TABLE `metric_snapshot` (
	`day` text NOT NULL,
	`key` text NOT NULL,
	`value` real NOT NULL,
	PRIMARY KEY(`day`, `key`)
);
--> statement-breakpoint
CREATE TABLE `notification` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`at` integer NOT NULL,
	`kind` text NOT NULL,
	`title` text NOT NULL,
	`body` text NOT NULL,
	`url` text,
	`delivered` integer NOT NULL,
	`error` text
);
--> statement-breakpoint
CREATE INDEX `notification_at_idx` ON `notification` (`at`);--> statement-breakpoint
CREATE TABLE `playbook` (
	`slug` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`summary` text NOT NULL,
	`steps` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `posture_item` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`source` text NOT NULL,
	`kind` text NOT NULL,
	`externalId` text NOT NULL,
	`title` text NOT NULL,
	`severity` integer NOT NULL,
	`resource` text,
	`detail` text,
	`url` text,
	`firstSeen` integer NOT NULL,
	`lastSeen` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `posture_key_idx` ON `posture_item` (`source`,`kind`,`externalId`);--> statement-breakpoint
CREATE TABLE `remediation` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`ref` text NOT NULL,
	`vulnerabilityId` integer NOT NULL,
	`title` text NOT NULL,
	`owner` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`dueAt` integer,
	`notes` text,
	`jiraKey` text,
	`jiraUrl` text,
	`jiraStatus` text,
	`jiraStatusCategory` text,
	`jiraSyncedAt` integer,
	`createdAt` integer NOT NULL,
	`createdBy` text NOT NULL,
	FOREIGN KEY (`vulnerabilityId`) REFERENCES `vulnerability`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `risk` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`ref` text NOT NULL,
	`title` text NOT NULL,
	`description` text,
	`category` text NOT NULL,
	`owner` text NOT NULL,
	`likelihood` integer NOT NULL,
	`impact` integer NOT NULL,
	`residualLikelihood` integer NOT NULL,
	`residualImpact` integer NOT NULL,
	`treatment` text NOT NULL,
	`treatmentPlan` text,
	`status` text DEFAULT 'open' NOT NULL,
	`reviewAt` integer,
	`createdAt` integer NOT NULL,
	`updatedAt` integer NOT NULL,
	`isSample` integer DEFAULT false NOT NULL
);
--> statement-breakpoint
CREATE TABLE `session` (
	`id` text PRIMARY KEY NOT NULL,
	`userId` text NOT NULL,
	`name` text NOT NULL,
	`email` text NOT NULL,
	`role` text NOT NULL,
	`createdAt` integer NOT NULL,
	`expiresAt` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `setting` (
	`key` text PRIMARY KEY NOT NULL,
	`value` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `sync_run` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`connector` text NOT NULL,
	`mode` text NOT NULL,
	`actor` text NOT NULL,
	`startedAt` integer NOT NULL,
	`finishedAt` integer,
	`status` text NOT NULL,
	`summary` text,
	`error` text
);
--> statement-breakpoint
CREATE INDEX `sync_run_started_idx` ON `sync_run` (`startedAt`);--> statement-breakpoint
CREATE TABLE `task_instance` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`templateId` integer NOT NULL,
	`periodKey` text NOT NULL,
	`dueAt` integer NOT NULL,
	`completedAt` integer,
	`completedBy` text,
	`notes` text,
	FOREIGN KEY (`templateId`) REFERENCES `task_template`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `task_instance_key_idx` ON `task_instance` (`templateId`,`periodKey`);--> statement-breakpoint
CREATE TABLE `task_template` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`slug` text NOT NULL,
	`title` text NOT NULL,
	`description` text,
	`cadence` text NOT NULL,
	`category` text NOT NULL,
	`link` text,
	`active` integer DEFAULT true NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `task_template_slug_unique` ON `task_template` (`slug`);--> statement-breakpoint
CREATE TABLE `vulnerability` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`pluginId` text NOT NULL,
	`name` text NOT NULL,
	`severity` integer NOT NULL,
	`cvss` real,
	`vpr` real,
	`cves` text NOT NULL,
	`family` text,
	`synopsis` text,
	`solution` text,
	`exploitAvailable` integer DEFAULT false NOT NULL,
	`kev` integer DEFAULT false NOT NULL,
	`kevDueAt` integer,
	`kevRansomware` integer DEFAULT false NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `vuln_plugin_idx` ON `vulnerability` (`pluginId`);