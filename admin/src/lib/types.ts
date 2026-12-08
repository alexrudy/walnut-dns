// Shapes of the JSON served by the walnut-api crate (see `api/src/zone.rs`).

export type ZoneStatus = 'External' | 'Active' | 'Inactive';

/** The statuses an admin may switch a zone between. */
export type ToggleableStatus = Extract<ZoneStatus, 'Active' | 'Inactive'>;

export interface DnsRecord {
	name: string;
	dns_class: string;
	ttl: number;
	type: string;
	/** Shape depends on `type`; use `formatRData` to display it. */
	data: unknown;
	mdns_cache_flush: boolean;
	proof?: string;
	expires: string | null;
	sections: number;
}

export interface Zone {
	id: string;
	status: ZoneStatus;
	zone_type: string;
	name: string;
	origin: string;
	allow_axfr: boolean;
	dns_class: string;
	records: DnsRecord[];
}

/** A zone as shown in the zone list, without its records. */
export type ZoneSummary = Omit<Zone, 'records'>;
