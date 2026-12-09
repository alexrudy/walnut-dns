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
}
