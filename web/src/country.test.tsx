import { renderToStaticMarkup } from 'react-dom/server';
import { expect, test } from 'vitest';
import { CountryLabel } from './country';

test('region flags use bundled assets and a visible localized name', () => {
  const html = renderToStaticMarkup(<CountryLabel code="nl" />);
  expect(html).toContain(new Intl.DisplayNames(undefined, { type: 'region' }).of('NL'));
  expect(html).toContain('alt=""');
  expect(html).toMatch(/src="\/(?!\/)[^"]*\/nl\.svg/);
});

test.each(['', '../us', 'XX', 'ZZ', '//example.org/icon.svg'])('avoids image requests for %s', code => {
  const html = renderToStaticMarkup(<CountryLabel code={code} />);
  expect(html).not.toContain('<img');
  expect(html).not.toBe('');
});
