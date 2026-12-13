import { createRoot, type Root } from 'react-dom/client';
import { ShipmentTracker, type ShipmentTrackerProps } from '../components/ShipmentTracker';

const mountedRoots = new WeakMap<HTMLElement, Root>();

export function mountNeydhalShipmentTracker(container: HTMLElement, props: ShipmentTrackerProps): void {
  if (!container) return;
  let root = mountedRoots.get(container);
  if (!root) {
    root = createRoot(container);
    mountedRoots.set(container, root);
  }
  root.render(<ShipmentTracker {...props} />);
}

export function unmountNeydhalShipmentTracker(container: HTMLElement): void {
  if (!container) return;
  const root = mountedRoots.get(container);
  if (root) {
    root.unmount();
    mountedRoots.delete(container);
  }
}

declare global {
  interface Window {
    mountNeydhalShipmentTracker?: typeof mountNeydhalShipmentTracker;
    unmountNeydhalShipmentTracker?: typeof unmountNeydhalShipmentTracker;
  }
}

if (typeof window !== 'undefined') {
  window.mountNeydhalShipmentTracker = mountNeydhalShipmentTracker;
  window.unmountNeydhalShipmentTracker = unmountNeydhalShipmentTracker;
  window.dispatchEvent(new CustomEvent('neydhal:shipment-tracker-ready'));
}
