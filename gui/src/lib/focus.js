// The keyboard must not be thrown back to the start of the page when the element it was on goes away: a button that
// closes its own box, a row that moves to another list. The focus then goes to what is nearest to the old place.
const CAN = 'button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary, a[href], [tabindex="0"]';
const visible = (el) => !el.checkVisibility || el.checkVisibility();

/** Watch `root`; `fallback()` gives the element to use when nothing near is left. Returns a function that ends it. */
export function guardFocus(root, fallback) {
  let trail = [];                // the focused element with its ancestors, and which of the focusable things in each it was
  const remember = (e) => {
    trail = [];
    for (let el = e.target; el && el !== root.parentElement; el = el.parentElement) {
      trail.push({ el, i: el === e.target ? 0 : [...el.querySelectorAll(CAN)].indexOf(e.target) });
    }
  };
  const look = () => {
    const doc = root.ownerDocument;
    if (!trail.length || trail[0].el.isConnected || (doc.activeElement && doc.activeElement !== doc.body)) return;
    const near = trail.find(({ el, i }) => el.isConnected && el !== root && i >= 0 && el.querySelector(CAN));
    const far = fallback();
    const list = near && !near.el.contains(far) ? [...near.el.querySelectorAll(CAN)].filter(visible) : [];
    trail = [];
    (list[Math.min(near?.i ?? 0, list.length - 1)] || far)?.focus({ preventScroll: true });
  };
  const seen = new MutationObserver(look);
  root.addEventListener('focusin', remember);
  seen.observe(root, { childList: true, subtree: true });
  return () => { seen.disconnect(); root.removeEventListener('focusin', remember); };
}
