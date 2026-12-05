"""
OMEMO interop bot for the dev stack. Signs in as a dev user and:

- answers an encrypted message with an encrypted "echo: <text>";
- answers the plain message "start" by opening an encrypted session to the
  sender itself, sending "hello from python-omemo".

Trust is blind (BTBV) and kept in memory: each run is a new device.
"""
import asyncio
import logging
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
        msg = self.make_message(mto=to.bare, mtype="chat")
        msg["body"] = text
        encrypted, errors = await self.plugin["xep_0384"].encrypt_message(msg, {JID(to.bare)})
        for e in errors:
            logging.warning("encryption error: %r", e)
        if encrypted is not None:
            encrypted.send()

    async def on_message(self, stanza: Message) -> None:
        if stanza["type"] not in {"chat", "normal"} or stanza["from"].bare == self.boundjid.bare:
            return
        omemo = self.plugin["xep_0384"]
        sender = stanza["from"]
        if omemo.is_encrypted(stanza):
            try:
                msg, device = await omemo.decrypt_message(stanza)
            except Exception as e:  # noqa: BLE001 - report every failure to the test
                logging.exception("decrypt failed")
                self.send_message(mto=sender.bare, mtype="chat", mbody=f"decrypt failed: {type(e).__name__}: {e}")
                return
            body = msg["body"]
            if body:
                print(f"DECRYPTED from {device.bare_jid}/{device.device_id}: {body}", flush=True)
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
