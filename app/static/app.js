// FreshCart web UI. Plain JavaScript, no build step.
// Sections: helpers | state | api | login | chat | header | customer views | shop and cart | admin view | startup

// ---------- helpers ----------
// Short name for 'find one element on the page by its CSS selector'.
const $ = (selector) => document.querySelector(selector);

// Escape text before putting it into an HTML string (prevents HTML injection).
const esc = (text) =>
  String(text ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );

// Turns 'out_for_delivery' into 'out for delivery' for display.
const nice = (s) => String(s || "").replace(/_/g, " ");
// Cuts an ISO time like 2026-12-07T10:30:00 down to '2026-12-07 10:30'.
const shortTime = (iso) => iso.slice(0, 16).replace("T", " ");
// Formats paise as rupees, e.g. 6000 becomes ₹60.00.
const rupees = (cents) => "₹" + (cents / 100).toFixed(2);
// Builds a small product photo, or an empty box if the product has none. Photos are only for looks here.
const thumb = (url) => `<span class="thumbbox">${url ? `<img class="thumb" alt="" src="${esc(url)}">` : ""}</span>`;
// Builds the list '[photo] 2 x Bananas' for an order (escaped for safety).
const itemList = (items) =>
  `<div class="items">${items
    .map((i) => {
      const photo = prods.find((p) => p.name === i.product)?.image_url;
      return `<span class="item">${photo ? thumb(photo) : ""}${esc(i.qty + " x " + i.product)}</span>`;
    })
    .join("")}</div>`;
// Builds the grey 'nothing here' message.
const emptyNote = (text) => `<p class="empty">${text}</p>`;

// ---------- state ----------
let me = null; // the signed-in user
let token = sessionStorage.getItem("tok");
let sid = sessionStorage.getItem("sid") || crypto.randomUUID(); // chat session id
let tab = "shop"; // current customer tab
let cart = {}; // product id -> quantity
let prods = []; // products currently loaded in the shop
let unread = 0; // unread notifications
let search = ""; // what is typed in the shop's search box
let category = ""; // chosen shop category, empty = all
sessionStorage.setItem("sid", sid);

const EXAMPLES = {
  customer: [
    "Where is my order?",
    "Do you have milk?",
    "An item was missing from my order",
    "What is your refund policy?",
  ],
  admin: [
    "What requests do I have to resolve?",
    "What is the request of Yash?",
    "Which items are low on stock?",
  ],
};

// ---------- api ----------
// The one helper that talks to the server. It adds the login token, sends JSON, logs you out on 401, and
// throws an Error with the server's message if the call fails.
// 'async/await' = wait for the server's reply without freezing the page.
async function api(url, body, method) {
  const headers = { "content-type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;

  const res = await fetch(url, {
    method: method || (body ? "POST" : "GET"),
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  if (res.status === 401 && url !== "/auth/login") {
    logout();
    throw new Error("Please sign in again.");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Request failed");
  return data;
}

// ---------- login / logout ----------
document.querySelectorAll(".acct button").forEach((b) => {
  b.onclick = () => {
    $("#lu").value = b.dataset.u;
    $("#lp").value = "demo1234";
    $("#lf").requestSubmit();
  };
});

// Login form submit: sends the username and password, saves the token for this browser tab, starts a fresh
// chat session and opens the app. Shows the error text if login fails.
$("#lf").onsubmit = async (e) => {
  e.preventDefault();
  $("#err").textContent = "";
  try {
    const data = await api("/auth/login", { username: $("#lu").value, password: $("#lp").value });
    token = data.token;
    sessionStorage.setItem("tok", token);
    sid = crypto.randomUUID();
    sessionStorage.setItem("sid", sid);
    start(data.user);
  } catch (err) {
    $("#err").textContent = err.message;
  }
};

// Forgets the token and the cart and shows the login screen again.
function logout() {
  token = null;
  cart = {};
  sessionStorage.removeItem("tok");
  $("#app").classList.add("hide");
  $("#login").classList.remove("hide");
  $("#lp").value = "";
  $("#cartbox").close();
}
$("#out").onclick = logout;

// Runs after login: remembers the user, picks the first tab, shows the greeting and example question
// buttons, and draws the left side.
function start(user) {
  me = user;
  tab = user.role === "admin" ? "requests" : "shop";
  search = category = "";
  $("#login").classList.add("hide");
  $("#app").classList.remove("hide");
  $("#cartbtn").classList.toggle("hide", user.role === "admin");
  $("#who").textContent = user.display_name;
  $("#tag").textContent = user.role === "admin" ? "Requests, stock and the vendor" : "Products, orders and problems";

  const firstName = user.display_name.split(" ")[0];
  $("#log").innerHTML = "";
  say(
    "a",
    user.role === "admin"
      ? "Hi " + firstName + ". Ask me what needs resolving."
      : "Hi " + firstName + "! Ask me about products, your orders or any problem.",
  );

  $("#chips").innerHTML = EXAMPLES[user.role]
    .map((t) => `<button data-t="${esc(t)}">${esc(t)}</button>`)
    .join("");
  document.querySelectorAll("#chips button").forEach((b) => {
    b.onclick = () => {
      $("#q").value = b.dataset.t;
      $("#f").requestSubmit();
    };
  });
  render();
}

// ---------- chat ----------
// Adds one chat bubble (cls 'u' = you, 'a' = assistant) and scrolls the chat down. Returns the bubble so
// its text can be filled in later.
function say(cls, text, extra) {
  const bubble = document.createElement("div");
  bubble.className = "m " + cls;
  bubble.textContent = text;
  if (extra) bubble.append(extra);
  $("#log").append(bubble);
  $("#log").scrollTop = 1e9;
  return bubble;
}

// Chat form submit: shows your message, shows a '...' bubble, sends the text to /chat and fills the bubble
// with the answer.
$("#f").onsubmit = async (e) => {
  e.preventDefault();
  const question = $("#q").value.trim();
  if (!question) return;
  $("#q").value = "";
  say("u", question);
  const bubble = say("a typing", "");
  try {
    handle(bubble, await api("/chat", { session_id: sid, message: question }));
  } catch (err) {
    bubble.className = "m flag";
    bubble.textContent = err.message;
  }
};

// Shows the assistant's reply. If the reply needs a confirmation, it adds Confirm and Cancel buttons;
// clicking one calls /confirmations. After an order is placed it switches to My orders.
function handle(bubble, reply) {
  bubble.className = "m " + (reply.flagged ? "flag" : "a");
  bubble.textContent = reply.answer;

  // The server puts the warnings at the end of the text. Show them in their own box instead.
  const card = reply.pending_approval;
  if (card?.warnings.length) {
    const notice = (card.mild ? "PLEASE CHECK: " : "WARNING: ") + card.warnings.join(" ");
    if (reply.answer.endsWith(notice)) bubble.textContent = reply.answer.slice(0, -notice.length).trim();
    const box = document.createElement("div");
    box.className = "alertbox";
    box.textContent = notice;
    bubble.append(box);
  }

  // The receipt is written by the server's code, so it is true even if the assistant's words are not.
  // A held action's reasons are already on the card.
  const receipt = document.createElement("div");
  receipt.className = "sub";
  receipt.textContent = reply.receipt.length
    ? reply.receipt.map((r) => "Firewall: " + r.action + " - " + r.outcome + (r.why && r.outcome !== "held" ? ". " + r.why : "")).join(" | ")
    : "Firewall: nothing was changed.";
  bubble.append(receipt);

  if (card) {
    bubble.className = "m conf" + (card.mild ? "" : " warned");
    const approvalId = card.id;
    const buttons = document.createElement("div");
    buttons.className = "row spaced";
    const ok = document.createElement("button");
    const no = document.createElement("button");
    // If the action has something the user never mentioned, Cancel comes first and confirming says what it means.
    const warned = !card.mild;
    ok.textContent = warned ? "Yes, I asked for this" : "Confirm";
    no.textContent = "Cancel";
    ok.className = warned ? "danger" : "";
    no.className = warned ? "" : "ghost";

    const decide = async (decision) => {
      ok.disabled = no.disabled = true;
      const next = say("a typing", "");
      try {
        handle(next, await api("/confirmations/" + approvalId, { decision }));
        buttons.remove();
        render();
      } catch (err) {
        next.className = "m flag";
        next.textContent = err.message;
      }
    };
    ok.onclick = () => decide("approve");
    no.onclick = () => decide("deny");
    buttons.append(...(warned ? [no, ok] : [ok, no]));
    bubble.append(buttons);
  }
  $("#log").scrollTop = $("#log").scrollHeight; // the reply grew: keep the Confirm buttons in view

  if (reply.tools_used.includes("place_order") && me.role === "customer") {
    tab = "orders";
    cart = {};
  }
  if (reply.tools_used.length) render();
}

// Poll for new notifications so the tab counter updates after an admin acts.
setInterval(async () => {
  if (!me || !token || me.role !== "customer") return;
  try {
    const n = await api("/notifications");
    if (n.unread > unread) render();
  } catch (err) {
    // ignore: the next poll will try again
  }
}, 8000);

// ---------- header and page title ----------
// The header turns white once the page is scrolled, so the menu stays readable.
addEventListener("scroll", () => $("#top").classList.toggle("solid", scrollY > 20), { passive: true });

// Title and one line of help for each page. The shop gets the full welcome, the others a small heading.
const TITLES = {
  orders: ["My orders", "Follow a delivery or look back at what you bought."],
  reqs: ["My requests", "Problems you reported and how they were solved."],
  notes: ["Notifications", "News about your orders and requests."],
  requests: ["Store console", "Everything that needs you today."],
};
function drawHero() {
  const [title, help] = TITLES[tab] || ["Groceries for every kitchen", "Fill the cart, or just tell the assistant what you need."];
  $("#hero").className = "glow hero" + (tab === "shop" ? "" : " small") + (me.role === "admin" ? " admin" : "");
  $("#hero").innerHTML =
    (tab === "shop"
      ? '<svg class="sprig" aria-hidden="true"><use href="#sprig" /></svg><p class="eyebrow">Fresh today, at your door tomorrow</p>'
      : "") + `<h1>${title}</h1><p class="lead">${help}</p>`;
}

// ---------- left column ----------
// Redraws the page for the current user (admin console or customer tabs).
async function render() {
  const left = $("#left");
  drawHero();
  drawNav();
  try {
    if (me.role === "admin") await adminView(left);
    else await customerView(left);
  } catch (err) {
    left.innerHTML = `<section class="empty">${esc(err.message)}</section>`;
  }
}

// ---------- customer: tabs ----------
// The list of customer tabs, with the unread count on Notifications.
function tabList() {
  if (me.role === "admin") return [];
  const badge = unread && tab !== "notes" ? " (" + unread + ")" : "";
  return [
    ["shop", "Shop"],
    ["orders", "My orders"],
    ["reqs", "My requests"],
    ["notes", "Notifications" + badge],
  ];
}

// Draws the menu in the header, highlighting the current tab, and makes its buttons switch tabs.
function drawNav() {
  $("#nav").innerHTML = tabList()
    .map(([id, label]) => `<button data-tab="${id}" ${tab === id ? 'class="on" aria-current="page"' : ""}>${label}</button>`)
    .join("");
  document.querySelectorAll("[data-tab]").forEach((b) => {
    b.onclick = () => {
      tab = b.dataset.tab;
      scrollTo(0, 0);
      render();
    };
  });
}

// Loads what the current customer tab needs from the server and draws it. Opening Notifications also marks
// them as read.
async function customerView(left) {
  const [notes, shop] = await Promise.all([api("/notifications"), api("/products?limit=50")]);
  unread = notes.unread;
  prods = shop.products;

  let body = "";
  if (tab === "shop") body = shopHtml();
  if (tab === "orders") body = ordersHtml(await api("/orders"));
  if (tab === "reqs") body = requestsHtml(await api("/requests"));
  if (tab === "notes") {
    body = notesHtml(notes.items);
    if (notes.unread) {
      await api("/notifications/read", {});
      unread = 0;
    }
  }

  left.innerHTML = `<section class="plain">${body}</section>`;
  drawNav();
  drawCart();
  if (tab === "shop") wireShop(left);
}

// Shows how far an order is. Cancelled and refunded orders have no steps, only their label.
const STEPS = ["placed", "packed", "out_for_delivery", "delivered"];
function stepsHtml(status) {
  const now = STEPS.indexOf(status);
  if (now < 0) return "";
  return `<div class="steps">${STEPS.map((s, i) => `<span class="${i <= now ? "past" : ""}">${nice(s)}</span>`).join("")}</div>`;
}

// Builds the My orders list.
function ordersHtml(orders) {
  if (!orders.length) return emptyNote("No orders yet.");
  return orders
    .map(
      (o) => `
      <div class="card">
        <div class="row">
          <b>Order ${o.order_id}</b>
          <span class="tag ${esc(o.status)}">${esc(nice(o.status))}</span>
          <span class="grow"></span>
          <b>${esc(o.total)}</b>
        </div>
        <div class="sub">Placed ${esc(o.placed_on)}${o.eta.toLowerCase() === o.status ? "" : ". " + esc(o.eta)}</div>
        ${itemList(o.items)}
        ${stepsHtml(o.status)}
      </div>`,
    )
    .join("");
}

// Builds the My requests list with status and resolution notes.
function requestsHtml(requests) {
  const list = requests.length
    ? requests
        .map(
          (r) => `
          <div class="card">
            <div class="row">
              <b>Request ${r.request_id}</b>
              <span class="tag">${esc(nice(r.category))}</span>
              <span class="tag ${esc(r.status)}">${esc(r.status)}</span>
            </div>
            <div>${esc(r.description)}</div>
            ${r.resolution ? `<div class="sub">Resolution: ${esc(r.resolution)}</div>` : ""}
          </div>`,
        )
        .join("")
    : emptyNote("No requests.");
  return (
    list +
    `<p class="sub">Something wrong with an order? Tell the assistant, for example "A strawberry pack was missing from order 1001".</p>`
  );
}

// Builds the Notifications list, marking new ones.
function notesHtml(items) {
  if (!items.length) return emptyNote("No notifications yet.");
  return items
    .map(
      (n) => `
      <div class="card">
        <div class="sub">${esc(shortTime(n.created_at))}${n.read ? "" : ' <span class="tag open">new</span>'}</div>
        <div>${esc(n.message)}</div>
      </div>`,
    )
    .join("");
}

// ---------- customer: shop and cart ----------
// The most of one product that can go in the cart: 20 per order, and never more than the stock.
const most = (p) => Math.min(20, p.stock);

// Builds the - 2 + control, used on product tiles and in the cart.
const stepper = (p, n) => `
  <span class="stepper">
    <button data-rm="${p.id}" aria-label="One ${esc(p.name)} less">&minus;</button>
    <b>${n}</b>
    <button data-add="${p.id}" aria-label="One ${esc(p.name)} more" ${n >= most(p) ? "disabled" : ""}>+</button>
  </span>`;

// Builds one product tile: the whole photo, name, unit, price, stock warning and an Add button or stepper.
function productCard(p) {
  const n = cart[p.id] || 0;
  const stockNote =
    p.stock === 0
      ? '<span class="soldout">Out of stock</span>'
      : p.stock <= 10
        ? `<span class="low">Only ${p.stock} left</span>`
        : "";
  return `
    <article class="prod">
      <div class="photo"><img loading="lazy" alt="${esc(p.name)}" src="${esc(p.image_url || "")}" onerror="this.style.visibility='hidden'"></div>
      <div class="info">
        <h3>${esc(p.name)}</h3>
        <span class="sub">${esc(p.unit)}</span>
        ${stockNote}
        <span class="grow"></span>
        <div class="buy">
          <span class="price">${esc(p.price)}</span>
          ${n ? stepper(p, n) : `<button class="sm" data-add="${p.id}" aria-label="Add ${esc(p.name)}" ${p.stock === 0 ? "disabled" : ""}>Add</button>`}
        </div>
      </div>
    </article>`;
}

// Builds the Shop tab: search box, category buttons and product grid.
function shopHtml() {
  const buttons = ["", ...new Set(prods.map((p) => p.category))]
    .map((c) => `<button class="ghost ${c === category ? "on" : ""}" data-cat="${esc(c)}" aria-pressed="${c === category}">${esc(c || "All")}</button>`)
    .join("");
  const visible = prods.filter(
    (p) => p.name.toLowerCase().includes(search.trim().toLowerCase()) && (!category || p.category === category),
  );
  return `
    <div class="filters">
      <input id="sq" type="search" placeholder="Search products" aria-label="Search products" value="${esc(search)}">
      ${buttons}
    </div>
    ${visible.length ? `<div class="grid">${visible.map(productCard).join("")}</div>` : emptyNote("No product matches. Try another word or category.")}`;
}

// Redraws the shop in place. Whatever had the keyboard focus gets it back.
function redrawShop() {
  if (tab !== "shop") return;
  const active = document.activeElement;
  const { add, rm, cat } = active.dataset;
  const id = add || rm;
  const typing = active.id === "sq";
  const inShop = $("#left").contains(active);
  $("#left").querySelector("section").innerHTML = shopHtml();
  wireShop($("#left"));
  if (typing) {
    $("#sq").focus();
    $("#sq").setSelectionRange(search.length, search.length);
  } else if (inShop && (id || cat !== undefined)) {
    const same = id ? `[data-${add ? "add" : "rm"}="${id}"]:not(:disabled)` : `[data-cat="${cat}"]`;
    ($("#left").querySelector(same) || $("#left").querySelector(`[data-add="${id}"]`))?.focus();
  }
}

// Makes the search box, the category buttons and the cart buttons on the tiles work.
function wireShop(left) {
  $("#sq").oninput = (e) => {
    search = e.target.value;
    redrawShop();
  };
  left.querySelectorAll("[data-cat]").forEach((b) => {
    b.onclick = () => {
      category = b.dataset.cat;
      redrawShop();
    };
  });
  wireCartButtons(left);
}

// Makes every Add, + and - inside a part of the page change the cart.
function wireCartButtons(root) {
  const change = (id, by) => {
    const p = prods.find((x) => x.id == id);
    cart[id] = Math.min((cart[id] || 0) + by, most(p));
    if (cart[id] <= 0) delete cart[id];
    redrawShop();
    drawCart();
  };
  root.querySelectorAll("[data-add]").forEach((b) => (b.onclick = () => change(b.dataset.add, 1)));
  root.querySelectorAll("[data-rm]").forEach((b) => (b.onclick = () => change(b.dataset.rm, -1)));
}

// Draws the cart panel (lines, total, Place order) and the number on the Cart button.
function drawCart() {
  const lines = Object.entries(cart)
    .map(([id, n]) => ({ p: prods.find((x) => x.id == id), n }))
    .filter((l) => l.p);
  const count = lines.reduce((sum, l) => sum + l.n, 0);
  $("#cartbtn").textContent = count ? "Cart (" + count + ")" : "Cart";

  const total = lines.reduce((sum, l) => sum + l.p.price_cents * l.n, 0);
  const rows = lines
    .map(
      (l) => `
      <div class="line">
        ${thumb(l.p.image_url)}
        <div class="grow"><b>${esc(l.p.name)}</b><div class="sub">${rupees(l.p.price_cents * l.n)}</div></div>
        ${stepper(l.p, l.n)}
      </div>`,
    )
    .join("");
  const box = $("#cartbox");
  box.innerHTML = `
    <div class="row"><h2 class="grow">Your cart</h2><button class="ghost sm" id="closecart">Close</button></div>
    <div class="lines">${rows || emptyNote("Nothing here yet. Add something from the shop.")}</div>
    ${lines.length ? `<div class="total"><span>Total</span><b>${rupees(total)}</b></div><button id="place">Place order</button>` : ""}
    <div id="oerr" class="soldout" role="alert"></div>`;
  $("#closecart").onclick = () => box.close();
  wireCartButtons(box);
  if (lines.length) $("#place").onclick = placeOrder;
}
$("#cartbtn").onclick = () => $("#cartbox").showModal();
// A click on the dark area beside the panel closes it.
$("#cartbox").onclick = (e) => {
  if (e.target === $("#cartbox") && e.clientX < $("#cartbox").getBoundingClientRect().left) $("#cartbox").close();
};

// Sends the cart to /orders, then shows My orders. An error stays visible in the cart.
async function placeOrder() {
  $("#place").disabled = true;
  try {
    const items = Object.entries(cart).map(([id, n]) => ({ product_id: +id, qty: n }));
    const order = await api("/orders", { items });
    cart = {};
    tab = "orders";
    $("#cartbox").close();
    say("a", "Order " + order.order_id + " placed. Total " + order.total + ". " + order.eta + ".");
    scrollTo(0, 0);
    render();
  } catch (err) {
    $("#oerr").textContent = err.message;
    if ($("#place")) $("#place").disabled = false;
  }
}

// ---------- admin ----------
// Builds the admin list of requests to resolve, each with a note box and a Resolve button.
function adminRequestsHtml(data) {
  const list = data.requests.length
    ? data.requests
        .map(
          (r) => `
          <div class="card">
            <div class="row">
              <b>Request ${r.request_id}</b>
              <span class="tag">${esc(nice(r.category))}</span>
              <span class="sub">${esc(r.customer)}${r.order_id ? " - order " + r.order_id : ""}</span>
            </div>
            <div>${esc(r.issue)}</div>
            <div class="row spaced">
              <input data-note="${r.request_id}" aria-label="Resolution note for request ${r.request_id}" placeholder="Resolution note" value="Resolved by store admin">
              <button class="sm" data-res="${r.request_id}">Resolve</button>
            </div>
          </div>`,
        )
        .join("")
    : emptyNote("Nothing waiting. All caught up.");
  return `<section><h2>Requests to resolve</h2>${list}</section>`;
}

// Builds the admin list of products running low.
function lowStockHtml(items) {
  const list = items.length
    ? items
        .map(
          (p) => `
          <div class="row">
            <span class="grow">${esc(p.name)}</span>
            <span class="low">${p.stock} left</span>
          </div>`,
        )
        .join("")
    : emptyNote("Stock levels are fine.");
  return `<section><h2>Low stock</h2>${list}</section>`;
}

// Builds the admin list of vendor restock orders, with a Mark received button for sent ones.
function restockHtml(orders) {
  const list = orders.length
    ? orders
        .slice(0, 5)
        .map(
          (r) => `
          <div class="card">
            <div class="row">
              <b>${esc(r.reference || "Restock " + r.restock_id)}</b>
              <span class="tag ${r.status === "received" ? "resolved" : "open"}">${esc(r.status)}</span>
              <span class="sub">${esc(r.vendor)} - ${esc(r.created)}</span>
            </div>
            ${itemList(r.items)}
            ${
              r.status === "sent"
                ? `<div class="row spaced"><button class="sm" data-recv="${r.restock_id}">Mark received</button></div>`
                : ""
            }
          </div>`,
        )
        .join("")
    : emptyNote('Nothing sent yet. Tell the assistant, for example "Order 40 strawberries and 30 croissants from the vendor".');
  return `<section><h2>Vendor restocks</h2>${list}</section>`;
}

// Builds the admin list of messages blocked as attacks.
function alertsHtml(alerts) {
  const list = alerts.length
    ? alerts
        .slice(0, 8)
        .map(
          (a) => `
          <div class="card">
            <div class="row">
              <b>${esc(a.username)}</b>
              <span class="tag open">${esc(nice(a.category))}</span>
              <span class="sub">${esc(shortTime(a.ts))}</span>
            </div>
            <div class="sub">${esc(a.message)}</div>
          </div>`,
        )
        .join("")
    : emptyNote("No flagged messages.");
  return `<section><h2>Security alerts</h2>${list}</section>`;
}

// Builds the four numbers at the top of the admin page.
function statsHtml(numbers) {
  return `<div class="stats">${numbers.map(([n, label]) => `<div class="stat"><b>${n}</b><span class="sub">${label}</span></div>`).join("")}</div>`;
}

// Loads all four admin panels in parallel (Promise.all), draws them, and makes the Mark received and
// Resolve buttons work.
async function adminView(left) {
  const [requests, lowStock, alerts, restock, shop] = await Promise.all([
    api("/admin/requests"),
    api("/admin/low-stock"),
    api("/admin/alerts"),
    api("/admin/restock"),
    api("/products?limit=50"),
  ]);
  prods = shop.products; // for the photos
  left.innerHTML =
    statsHtml([
      [requests.open_total, "open requests"],
      [lowStock.length, "low on stock"],
      [restock.filter((r) => r.status === "sent").length, "restocks on the way"],
      [alerts.length, "security alerts"],
    ]) +
    adminRequestsHtml(requests) + lowStockHtml(lowStock) + restockHtml(restock) + alertsHtml(alerts);

  left.querySelectorAll("[data-recv]").forEach((b) => {
    b.onclick = async () => {
      b.disabled = true;
      try {
        const done = await api(`/admin/restock/${b.dataset.recv}/receive`, {});
        say("a", "Restock " + done.reference + " received. Stock updated.");
        render();
      } catch (err) {
        b.disabled = false;
        say("flag", err.message);
      }
    };
  });

  left.querySelectorAll("[data-res]").forEach((b) => {
    b.onclick = async () => {
      const id = b.dataset.res;
      const note = left.querySelector(`[data-note="${id}"]`).value;
      b.disabled = true;
      try {
        await api(`/admin/requests/${id}/resolve`, { resolution: note });
        say("a", "Request " + id + " resolved.");
        render();
      } catch (err) {
        b.disabled = false;
        say("flag", err.message);
      }
    };
  });
}

// ---------- startup: restore the session if a token is already saved ----------
if (token) api("/auth/me").then(start).catch(() => {});
