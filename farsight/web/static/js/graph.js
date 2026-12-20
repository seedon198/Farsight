/* Attack-surface graph, built incrementally from MODULE_COMPLETED event
 * data already sent to the browser (see orchestrator.py's _org_summary /
 * _recon_summary / _typosquat_summary). No extra network calls. */
(() => {
  "use strict";

  let cy = null;
  const nodeIds = new Set();

  const STYLE = [
    {
      selector: "node",
      style: {
        "background-color": "#5aa9f0",
        label: "data(label)",
        "font-size": 7,
        color: "#ede9e1",
        "text-outline-width": 2,
        "text-outline-color": "#000000",
        "font-family": "IBM Plex Mono, monospace",
        width: 12,
        height: 12,
        "border-width": 2,
        "border-color": "#000000",
      },
    },
    {
      selector: 'node[kind = "root"]',
      style: { "background-color": "#ff5a1f", width: 28, height: 28, "font-size": 11, "border-width": 3 },
    },
    { selector: 'node[kind = "subdomain"]', style: { "background-color": "#5aa9f0" } },
    { selector: 'node[kind = "related"]', style: { "background-color": "#a39c90" } },
    {
      selector: 'node[kind = "typosquat-high"]',
      style: { "background-color": "#f2555a" },
    },
    {
      selector: 'node[kind = "typosquat-med"]',
      style: { "background-color": "#f2b33d" },
    },
    {
      selector: "edge",
      style: { "line-color": "#a39c90", width: 1, "curve-style": "haystack" },
    },
  ];

  function ensureCy(container, rootDomain) {
    if (cy) return cy;
    cy = cytoscape({
      container,
      elements: [{ data: { id: rootDomain, label: rootDomain, kind: "root" } }],
      style: STYLE,
      layout: { name: "preset" },
    });
    nodeIds.add(rootDomain);
    return cy;
  }

  function addNode(id, kind) {
    if (!id || nodeIds.has(id)) return;
    nodeIds.add(id);
    cy.add({ data: { id, label: id, kind } });
  }

  function addEdge(source, target) {
    if (!target || source === target) return;
    const edgeId = `${source}->${target}`;
    if (cy.getElementById(edgeId).length) return;
    cy.add({ data: { id: edgeId, source, target } });
  }

  function relayout() {
    cy.layout({
      name: "cose",
      animate: true,
      animationDuration: 400,
      fit: true,
      // Each scan module (org/recon/typosquat) triggers its own relayout
      // as its results arrive, so a graph that's already settled gets
      // re-laid-out 2-3 times as more nodes stream in. randomize:false
      // keeps already-placed nodes where they are and only settles the
      // newly added ones, instead of every call teleporting the whole
      // graph to fresh random positions and re-converging from scratch.
      randomize: false,
      // Defaults are tuned for small graphs; a real subdomain/typosquat
      // sweep can add hundreds of nodes, and the defaults let them
      // collide. Wider spacing + more iterations keeps it legible.
      nodeRepulsion: 8000000,
      idealEdgeLength: 60,
      nodeOverlap: 20,
      gravity: 40,
      numIter: 1000,
    }).run();
  }

  function zoomBy(factor) {
    if (!cy) return;
    const level = Math.max(0.1, Math.min(4, cy.zoom() * factor));
    cy.animate(
      { zoom: { level, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } } },
      { duration: 150 }
    );
  }

  function zoomIn() {
    zoomBy(1.25);
  }

  function zoomOut() {
    zoomBy(0.8);
  }

  function fitToScreen() {
    if (!cy) return;
    cy.animate({ fit: { padding: 24 } }, { duration: 150 });
  }

  function reset(container, rootDomain) {
    if (cy) {
      cy.destroy();
      cy = null;
    }
    nodeIds.clear();
    if (rootDomain) ensureCy(container, rootDomain);
  }

  function ingestOrg(container, rootDomain, data) {
    ensureCy(container, rootDomain);
    (data.related_domains || []).forEach((d) => {
      addNode(d, "related");
      addEdge(rootDomain, d);
    });
    (data.discovered_subdomains || []).forEach((d) => {
      addNode(d, "subdomain");
      addEdge(rootDomain, d);
    });
    relayout();
  }

  function ingestRecon(container, rootDomain, data) {
    ensureCy(container, rootDomain);
    (data.subdomains || []).forEach((d) => {
      addNode(d, "subdomain");
      addEdge(rootDomain, d);
    });
    relayout();
  }

  function ingestTyposquat(container, rootDomain, data) {
    ensureCy(container, rootDomain);
    (data.typosquats || []).forEach((t) => {
      if (!(t.has_dns || t.has_mx || t.http_status)) return;
      addNode(t.domain, t.risk_score >= 70 ? "typosquat-high" : "typosquat-med");
      addEdge(rootDomain, t.domain);
    });
    relayout();
  }

  window.FarsightGraph = {
    reset,
    ingestOrg,
    ingestRecon,
    ingestTyposquat,
    zoomIn,
    zoomOut,
    fitToScreen,
  };
})();
