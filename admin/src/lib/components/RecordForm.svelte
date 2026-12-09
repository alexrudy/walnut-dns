<script lang="ts">
	import { untrack } from 'svelte';
	import type { RecordInput } from '#lib/types.ts';

	let {
		record,
		pending,
		onsave,
		oncancel
	}: {
		record?: RecordInput;
		pending: boolean;
		onsave: (record: RecordInput) => void;
		oncancel: () => void;
	} = $props();

	const examples: Record<string, string> = {
		A: '192.0.2.1',
		AAAA: '2001:db8::1',
		CAA: '0 issue "ca.example.net"',
		CNAME: 'target.example.com.',
		MX: '10 mail.example.com.',
		NS: 'ns1.example.com.',
		PTR: 'host.example.com.',
		SOA: 'ns1 hostmaster 1 7200 3600 1209600 300',
		SRV: '10 5 443 host.example.com.',
		TXT: '"v=spf1 -all"'
	};

	// A copy to edit, which a reload of the page data must not overwrite.
	let draft = $state(
		untrack(() => ({
			name: record?.name ?? '',
			type: record?.type ?? 'A',
			ttl: record?.ttl ?? 300,
			data: record?.data ?? ''
		}))
	);

	let types = $derived([...new Set([...Object.keys(examples), draft.type])]);

	function submit(event: SubmitEvent) {
		event.preventDefault();
		onsave({ name: draft.name, type: draft.type, ttl: draft.ttl, data: draft.data });
	}
</script>

<form onsubmit={submit} class="flex flex-wrap items-end gap-3 font-sans">
	<label>
		<span class="block text-xs text-gray-500 dark:text-gray-400">Name</span>
		<input
			bind:value={draft.name}
			required
			placeholder="www or @"
			class="w-48 rounded-md border-gray-300 font-mono text-sm dark:border-gray-700"
		/>
	</label>
	<label>
		<span class="block text-xs text-gray-500 dark:text-gray-400">Type</span>
		<select bind:value={draft.type} class="rounded-md border-gray-300 text-sm dark:border-gray-700">
			{#each types as type (type)}
				<option>{type}</option>
			{/each}
		</select>
	</label>
	<label>
		<span class="block text-xs text-gray-500 dark:text-gray-400">TTL</span>
		<input
			type="number"
			bind:value={draft.ttl}
			required
			min="0"
			max="2147483647"
			class="w-28 rounded-md border-gray-300 text-sm dark:border-gray-700"
		/>
	</label>
	<label class="min-w-64 flex-1">
		<span class="block text-xs text-gray-500 dark:text-gray-400">Data</span>
		<input
			bind:value={draft.data}
			required
			placeholder={examples[draft.type]}
			class="w-full rounded-md border-gray-300 font-mono text-sm dark:border-gray-700"
		/>
	</label>
	<button
		type="submit"
		disabled={pending}
		class="rounded-md bg-blue-700 px-3 py-2 text-sm font-medium text-white hover:bg-blue-800 disabled:opacity-50"
	>
		Save
	</button>
	<button
		type="button"
		onclick={oncancel}
		class="rounded-md border border-gray-300 px-3 py-2 text-sm font-medium hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-800"
	>
		Cancel
	</button>
</form>
