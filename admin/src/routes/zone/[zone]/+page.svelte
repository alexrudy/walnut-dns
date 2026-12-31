<script lang="ts">
	import { resolve } from '$app/paths';
	import StatusBadge from '#lib/components/StatusBadge.svelte';
	import ToggleStatusForm from '#lib/components/ToggleStatusForm.svelte';
	import DeleteZoneForm from '#lib/components/DeleteZoneForm.svelte';
	import RecordsTable from '#lib/components/RecordsTable.svelte';
	import ZoneSettingsForm from '#lib/components/ZoneSettingsForm.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	let zone = $derived(data.zone);
</script>

<svelte:head>
	<title>{zone.name} · Walnut DNS</title>
</svelte:head>

<p class="mb-2 text-sm">
	<a href={resolve('/')} class="text-blue-700 hover:underline dark:text-blue-400">← All zones</a>
</p>

<div class="mb-4 flex items-center justify-between gap-4">
	<div class="flex items-center gap-3">
		<h1 class="font-mono text-2xl font-semibold">{zone.name}</h1>
		<StatusBadge status={zone.status} />
	</div>
	<ToggleStatusForm id={zone.id} status={zone.status} />
</div>

<!-- Keyed so that unsaved edits don't carry over to another zone. -->
{#key zone.id}
	<ZoneSettingsForm {zone} />
	<RecordsTable zone={zone.id} records={data.records} />
	<DeleteZoneForm {zone} />
{/key}
