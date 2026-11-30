import sax from "sax";

// Qualys's VM APIs answer in XML. This turns a response into plain nested
// objects: a leaf element becomes a string, an element with children an
// object, and a repeated element an array. Attributes are ignored. The
// parser is strict, fetches nothing, and expands only the standard XML
// entities, so a DOCTYPE in the response is read past, never acted on.

export type XmlNode = { [name: string]: XmlValue };
export type XmlValue = string | XmlNode | (string | XmlNode)[];

type Frame = { name: string; children: XmlNode; text: string; skip: boolean };

export function parseXml(xml: string, options: { skipText?: string[] } = {}): XmlNode {
  const skipText = new Set(options.skipText ?? []);
  const root: Frame = { name: "", children: {}, text: "", skip: false };
  const stack: Frame[] = [root];
  const parser = sax.parser(true, { trim: false, normalize: false, position: false });

  parser.onerror = (error) => {
    throw new Error(`The response was not well-formed XML (${error.message.split("\n")[0]}).`);
  };
  parser.onopentag = (tag) => {
    stack.push({ name: tag.name, children: {}, text: "", skip: skipText.has(tag.name) });
  };
  const onText = (text: string) => {
    const top = stack[stack.length - 1];
    if (!top.skip) top.text += text;
  };
  parser.ontext = onText;
  parser.oncdata = onText;
  parser.onclosetag = () => {
    const frame = stack.pop() as Frame;
    const parent = stack[stack.length - 1];
    const value: string | XmlNode = Object.keys(frame.children).length > 0 ? frame.children : frame.text.trim();
    const existing = parent.children[frame.name];
    if (existing === undefined) parent.children[frame.name] = value;
    else if (Array.isArray(existing)) existing.push(value);
    else parent.children[frame.name] = [existing, value];
  };

  parser.write(xml).close();
  return root.children;
}

/** Follow a path of element names; undefined if any step is missing. */
export function at(node: XmlValue | undefined, ...path: string[]): XmlValue | undefined {
  let current: XmlValue | undefined = node;
  for (const name of path) {
    if (current === undefined || typeof current === "string" || Array.isArray(current)) return undefined;
    current = current[name];
  }
  return current;
}

/** The element's children as a list, whether it appeared zero, one or many times. */
export function list(value: XmlValue | undefined): XmlNode[] {
  if (value === undefined) return [];
  const items = Array.isArray(value) ? value : [value];
  return items.filter((item): item is XmlNode => typeof item !== "string");
}

/** The element's text, or undefined when it is absent, empty or not a leaf. */
export function text(value: XmlValue | undefined): string | undefined {
  if (Array.isArray(value)) return text(value[0]);
  return typeof value === "string" && value !== "" ? value : undefined;
}
