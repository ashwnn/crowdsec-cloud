type Device = { readonly State: string };

export function healthCounts(devices: readonly Device[]) {
  const counts = { online: 0, offline: 0, unknown: 0 };
  for (const { State } of devices) {
    switch (State) {
      case 'Online': counts.online++; break;
      case 'Offline': counts.offline++; break;
      case 'Unknown': counts.unknown++; break;
    }
  }
  return counts;
}

function priority({ State }: Device) {
  return State === 'Offline' ? 0 : State === 'Unknown' ? 1 : State === 'Online' ? 2 : 3;
}

export function healthOrder(a: Device, b: Device) {
  return priority(a) - priority(b);
}
