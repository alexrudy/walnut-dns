<script lang="ts">
	import type { ZoneStatus } from '#lib/types.ts';

	let { status }: { status: ZoneStatus } = $props();

	const styles: Record<ZoneStatus, string> = {
		Active: 'bg-green-100 text-green-800',
		Inactive: 'bg-gray-200 text-gray-700',
		External: 'bg-blue-100 text-blue-800'
	};
</script>

<span class="inline-flex rounded-full px-2 py-0.5 text-xs font-medium {styles[status]}">
	{status}
</span>
