const names = new Intl.DisplayNames(undefined, { type: 'region', fallback: 'none' });
const flags = import.meta.glob<string>('/node_modules/flag-icons/flags/4x3/[a-z][a-z].svg', {
  eager: true, query: '?url&no-inline', import: 'default',
});

export function CountryLabel({ code }: { code: string }) {
  const region = code.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(region)) return <>Unknown region</>;
  const src = flags[`/node_modules/flag-icons/flags/4x3/${region.toLowerCase()}.svg`];
  return <span className="country-label" title={region}>
    {src && region !== 'XX' && <img alt="" loading="lazy" src={src} width={20} height={15} />}
    {names.of(region) ?? region}
  </span>;
}
