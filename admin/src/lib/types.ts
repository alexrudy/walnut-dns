// Shapes of the JSON served by the walnut-api crate (see `api/src/zone.rs` and `records.rs`).

export type ZoneStatus = 'External' | 'Active' | 'Inactive';

/** The statuses an admin may switch a zone between. */
export type ToggleableStatus = Extract<ZoneStatus, 'Active' | 'Inactive'>;

export type ZoneType = 'Primary' | 'Secondary' | 'External';

export interface Zone {
	id: string;
	status: ZoneStatus;
	zone_type: ZoneType;
	name: string;
	origin: string;
	allow_axfr: boolean;
	dns_class: string;
}

export type ZoneSettings = Pick<Zone, 'zone_type' | 'allow_axfr'>;

export interface NewZone {
	name: string;
	zone_type: ZoneType;
	/** The first is the primary nameserver. */
	nameservers: string[];
	/** Defaults to `hostmaster` at the zone. */
	admin_email?: string;
}

export interface RecordInput {
	name: string;
	type: string;
	ttl: number;
	/** Written as in a zone file, e.g. `10 mail.example.com.` for MX. */
	data: string;
}

export interface DnsRecord extends RecordInput {
	id: string;
	/** False when `data` can't be parsed back into the same record. */
	editable: boolean;
	/** True for a record made by DNSSEC signing, which can't be changed or removed. */
	generated: boolean;
}

export interface Listing<T> {
	/** How many matched, which may be more than `entries` holds. */
	total: number;
	entries: T[];
}

export interface CachedAnswer {
	id: string;
	name: string;
	type: string;
	result: string;
	/** Seconds until the entry expires. */
	ttl: number;
	/** Seconds since a client last asked. */
	idle: number;
	data: string[];
}

export interface CachedDelegation {
	zone: string;
	ttl: number;
	servers: { name: string; address: string | null }[];
}

export type FlushScope = { scope: 'all' } | { scope: 'name' | 'tree'; name: string };

export interface Flushed {
	answers: number;
	delegations: number;
}
