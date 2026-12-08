"""
OMEMO interop bot for the dev stack. Signs in as a dev user and:

Both OMEMO 0.3 and OMEMO 2: slixmpp-omemo has no SCE (XEP-0420) yet, so the
bot builds and opens OMEMO 2's SCE envelopes itself.

- answers an encrypted message with an encrypted "echo: <text>";
- answers the plain message "start" by opening an encrypted session to the
  sender itself, sending "hello from python-omemo".

Trust is blind (BTBV) and kept in memory: each run is a new device.
"""
import ast
import asyncio
import base64
import logging
import secrets
import xml.etree.ElementTree as ET
import os
import sys
from typing import Any, Dict, FrozenSet, Optional

from omemo.storage import Just, Maybe, Nothing, Storage
from omemo.types import DeviceInformation, JSONType
from slixmpp import JID, ClientXMPP
from slixmpp.plugins import register_plugin  # type: ignore[attr-defined]
from slixmpp.stanza import Message
from slixmpp.xmlstream.handler import CoroutineCallback
from slixmpp.xmlstream.matcher import MatchXPath
from slixmpp_omemo import TrustLevel, XEP_0384
import oldmemo
import oldmemo.etree
import twomemo
import twomemo.etree

SCE = "urn:xmpp:sce:1"


def sce_envelope(body: str, sender: str) -> bytes:
    env = ET.Element(f"{{{SCE}}}envelope")
    content = ET.SubElement(env, f"{{{SCE}}}content")
    ET.SubElement(content, "{jabber:client}body").text = body
    ET.SubElement(env, f"{{{SCE}}}rpad").text = base64.b64encode(secrets.token_bytes(12)).decode()
    ET.SubElement(env, f"{{{SCE}}}from", jid=sender)
    return ET.tostring(env)


def sce_body(plaintext: bytes, sender: str) -> str:
    env = ET.fromstring(plaintext)
    frm = env.find(f"{{{SCE}}}from")
    if env.tag != f"{{{SCE}}}envelope" or (frm is not None and frm.get("jid", "").split("/")[0] != sender):
        raise ValueError("bad SCE envelope")
    body = env.find(f"{{{SCE}}}content/{{jabber:client}}body")
    return body.text if body is not None and body.text else ""


class MemoryStorage(Storage):
    def __init__(self) -> None:
        super().__init__()
        self.data: Dict[str, JSONType] = {}

    async def _load(self, key: str) -> Maybe[JSONType]:
        return Just(self.data[key]) if key in self.data else Nothing()

    async def _store(self, key: str, value: JSONType) -> None:
        self.data[key] = value

    async def _delete(self, key: str) -> None:
        self.data.pop(key, None)


class OmemoPlugin(XEP_0384):
    default_config = {"fallback_message": "This message is OMEMO encrypted."}

    def plugin_init(self) -> None:
        self._storage = MemoryStorage()
        super().plugin_init()

    @property
    def storage(self) -> Storage:
        return self._storage

    @property
    def _btbv_enabled(self) -> bool:
        return True

    async def _devices_blindly_trusted(self, blindly_trusted: FrozenSet[DeviceInformation], identifier: Optional[str]) -> None:
        logging.info("blindly trusted %d device(s)", len(blindly_trusted))

    async def _prompt_manual_trust(self, manually_trusted: FrozenSet[DeviceInformation], identifier: Optional[str]) -> None:
        sm = await self.get_session_manager()
        for d in manually_trusted:
            await sm.set_trust(d.bare_jid, d.identity_key, TrustLevel.TRUSTED.value)


register_plugin(OmemoPlugin)


class Bot(ClientXMPP):
    def __init__(self, jid: str, password: str) -> None:
        super().__init__(jid, password)
        self.add_event_handler("session_start", self.start)
        self.add_event_handler("omemo_initialized", lambda _: print("OMEMO-READY", flush=True))
        self.register_handler(CoroutineCallback("messages", MatchXPath(f"{{{self.default_ns}}}message"), self.on_message))

    async def start(self, _: Any) -> None:
        self.send_presence()
        await self.get_roster()

    async def send_encrypted(self, to: JID, text: str) -> None:
        omemo = self.plugin["xep_0384"]
        await omemo.refresh_device_lists({JID(to.bare)})
        sm = await omemo.get_session_manager()
        messages, errors = await sm.encrypt(
            frozenset({to.bare}),
            {
                twomemo.twomemo.NAMESPACE: sce_envelope(text, self.boundjid.bare),
                oldmemo.oldmemo.NAMESPACE: text.encode(),
            },
            backend_priority_order=[twomemo.twomemo.NAMESPACE, oldmemo.oldmemo.NAMESPACE],
        )
        for e in errors:
            logging.warning("encryption error: %r", e)
        msg = self.make_message(mto=to.bare, mtype="chat", mbody="This message is OMEMO encrypted.")
        msg.enable("store")
        for m in messages:
            ser = twomemo.etree.serialize_message if m.namespace == twomemo.twomemo.NAMESPACE else oldmemo.etree.serialize_message
            msg.append(ser(m))
            print(f"SENT {m.namespace}", flush=True)
        msg.send()

    async def on_message(self, stanza: Message) -> None:
        if stanza["type"] not in {"chat", "normal"} or stanza["from"].bare == self.boundjid.bare:
            return
        omemo = self.plugin["xep_0384"]
        sender = stanza["from"]
        if omemo.is_encrypted(stanza):
            try:
                try:
                    msg, device = await omemo.decrypt_message(stanza)
                    body, ns = msg["body"], "0.3"
                except NotImplementedError as e:
                    # OMEMO 2 decrypted; only the SCE unpacking is missing upstream.
                    plaintext = ast.literal_eval(str(e).split("Plaintext: ", 1)[1])
                    if plaintext is None:
                        return  # an empty OMEMO message: session upkeep only
                    body, ns = sce_body(plaintext, sender.bare), "2"
            except Exception as e:  # noqa: BLE001 - report every failure to the test
                logging.exception("decrypt failed")
                self.send_message(mto=sender.bare, mtype="chat", mbody=f"decrypt failed: {type(e).__name__}: {e}")
                return
            if body:
                print(f"DECRYPTED omemo {ns} from {sender.bare}: {body}", flush=True)
                await self.send_encrypted(sender, f"echo: {body}")
        elif stanza["body"] == "start":
            await self.send_encrypted(sender, "hello from python-omemo")


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    bot = Bot(os.environ.get("BOT_JID", "carol@localhost"), os.environ.get("BOT_PASSWORD", "carol-dev-pw"))
    for p in ("xep_0030", "xep_0060", "xep_0163", "xep_0199", "xep_0280", "xep_0334", "xep_0380", "xep_0384"):
        bot.register_plugin(p)
    bot.ca_certs = os.environ.get("CA_FILE", "/ca.crt")
    bot.connect(host=os.environ.get("XMPP_HOST", "127.0.0.1"), port=int(os.environ.get("XMPP_PORT", "5222")))
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
