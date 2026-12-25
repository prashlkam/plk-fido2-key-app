"""Drives the app's CTAP2 engine with python-fido2's client and server code."""
import os, queue, socket, struct, subprocess, sys, threading, types, unittest

# python-fido2's NFC class only needs these names to import; the test supplies its own card connection.
for name in ("smartcard", "smartcard.CardConnection", "smartcard.CardConnectionDecorator", "smartcard.pcsc", "smartcard.pcsc.PCSCExceptions", "smartcard.System"):
    sys.modules[name] = types.ModuleType(name)
    sys.modules[name].__path__ = []
sys.modules["smartcard"].System = sys.modules["smartcard.System"]
sys.modules["smartcard.CardConnection"].CardConnection = type("CardConnection", (), {"T0_protocol": 1, "T1_protocol": 2})
sys.modules["smartcard.CardConnectionDecorator"].CardConnectionDecorator = object
for error in ("ListReadersException",):
    setattr(sys.modules["smartcard.pcsc.PCSCExceptions"], error, type(error, (Exception,), {}))

from fido2.client import ClientError, DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import CtapHidDevice
from fido2.hid.base import CtapHidConnection, HidDescriptor, parse_report_descriptor
from fido2.pcsc import CtapPcscDevice
from fido2.server import Fido2Server
from fido2.webauthn import AuthenticatorData

# python-fido2 creates a PIN helper before choosing the "uv" option, and that constructor fails for a key
# that verifies the user itself and has no PIN protocol. The helper is then never used, so let it be created.
_pin_init = ClientPin.__init__
def _tolerant_init(self, ctap, protocol=None):
    if protocol is None and not ctap.info.pin_uv_protocols:
        self.ctap, self.protocol = ctap, None
    else:
        _pin_init(self, ctap, protocol)
ClientPin.__init__ = _tolerant_init

ORIGIN = "https://example.com"
USER = {"id": b"user-1", "name": "alice", "displayName": "Alice"}


class App:
    """The engine running in its own process."""

    def __init__(self):
        java = os.path.join(os.environ["JAVA_HOME"], "bin", "java")
        self.proc = subprocess.Popen([java, "-cp", os.environ["CLASSPATH_FOR_TEST"], "dev.plk.fido2key.core.InteropServerKt"], stdout=subprocess.PIPE, text=True)
        port = int(self.proc.stdout.readline().split()[1])
        self.sock = socket.create_connection(("127.0.0.1", port))
        self.queues = {t: queue.Queue() for t in "HNC"}
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _exact(self, n):
        b = b""
        while len(b) < n:
            c = self.sock.recv(n - len(b))
            if not c:
                raise EOFError
            b += c
        return b

    def _read(self):
        try:
            while True:
                t, n = struct.unpack(">cI", self._exact(5))
                self.queues[t.decode()].put(self._exact(n))
        except (EOFError, OSError):
            pass

    def send(self, t, data):
        with self.lock:
            self.sock.sendall(struct.pack(">cI", t.encode(), len(data)) + data)

    def control(self, cmd):
        self.send("C", cmd.encode())
        return self.queues["C"].get(timeout=20).decode()

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        self.proc.wait(timeout=10)
        self.proc.stdout.close()


class HidConnection(CtapHidConnection):
    def __init__(self, app):
        self.app = app

    def read_packet(self):
        return self.app.queues["H"].get(timeout=10)

    def write_packet(self, data):
        self.app.send("H", data)

    def close(self):
        pass


class Card:
    """Looks like a smart card reader connection to python-fido2."""

    def __init__(self, app):
        self.app = app

    def connect(self, *a, **k):
        pass

    def disconnect(self):
        pass

    def transmit(self, apdu, protocol=None):
        self.app.send("N", bytes(apdu))
        r = self.app.queues["N"].get(timeout=10)
        return list(r[:-2]), r[-2], r[-1]


def hid_device(app):
    return CtapHidDevice(HidDescriptor("sim", 0, 0, 62, 62, "sim", None), HidConnection(app))


def nfc_device(app):
    return CtapPcscDevice(Card(app), "sim")


class Interop:
    device = None

    def setUp(self):
        self.app = App()
        self.addCleanup(self.app.close)
        self.app.control("generate")
        self.dev = type(self).device(self.app)
        self.client = Fido2Client(self.dev, DefaultClientDataCollector(ORIGIN), UserInteraction())
        self.server = Fido2Server({"id": "example.com", "name": "Example"}, attestation="direct")

    def register(self, user=USER, rk="discouraged", exclude=None, uv="required"):
        options, state = self.server.register_begin(user, exclude, resident_key_requirement=rk, user_verification=uv)
        result = self.client.make_credential(options.public_key)
        return self.server.register_complete(state, result).credential_data

    def sign_in(self, creds, allow=True, uv="required", pick=0):
        options, state = self.server.authenticate_begin(creds if allow else None, user_verification=uv)
        result = self.client.get_assertion(options.public_key).get_response(pick)
        self.server.authenticate_complete(state, creds, result)
        return AuthenticatorData(result.response.authenticator_data), result

    def prompts(self):
        return int(self.app.control("prompts"))

    def test_register_and_sign_in(self):
        c = self.register()
        data, _ = self.sign_in([c])
        self.assertTrue(data.is_user_verified() and data.is_user_present())
        self.assertEqual(data.counter, 0)

    def test_sign_in_without_username(self):
        c = self.register(rk="required")
        _, r = self.sign_in([c], allow=False)
        self.assertEqual(r.response.user_handle, b"user-1")

    def test_several_accounts_one_approval(self):
        a = self.register(rk="required")
        b = self.register({"id": b"user-2", "name": "bob", "displayName": "Bob"}, rk="required")
        before = self.prompts()
        handles = {self.sign_in([a, b], allow=False, pick=i)[1].response.user_handle for i in (0, 1)}
        self.assertEqual(handles, {b"user-1", b"user-2"})
        self.assertEqual(self.prompts() - before, 2)  # two sign-ins, one approval each

    def test_many_allowed_credentials(self):
        creds = [self.register({"id": bytes([i]), "name": str(i)}) for i in range(6)]
        for c in (creds[0], creds[5]):
            self.sign_in([c])
        self.sign_in(creds)

    def test_already_registered(self):
        c = self.register()
        with self.assertRaises(ClientError) as e:
            self.register(exclude=[c])
        self.assertEqual(e.exception.code, ClientError.ERR.DEVICE_INELIGIBLE)

    def test_unknown_credential_needs_no_prompt(self):
        c = self.register()
        other = Fido2Server({"id": "example.com", "name": "x"})
        before = self.prompts()
        with self.assertRaises(CtapError) as e:
            Ctap2(self.dev).get_assertion("evil.com", b"\0" * 32, [{"type": "public-key", "id": c.credential_id}])
        self.assertEqual(e.exception.code, CtapError.ERR.NO_CREDENTIALS)
        self.assertEqual(self.prompts(), before)

    def test_denied_user_never_gets_a_signature(self):
        c = self.register()
        self.app.control("deny")
        with self.assertRaises((ClientError, CtapError)):
            self.sign_in([c])
        with self.assertRaises((ClientError, CtapError)):
            self.register()

    def test_silent_check_gives_no_valid_signature(self):
        c = self.register()
        before = self.prompts()
        r = Ctap2(self.dev).get_assertion("example.com", b"\0" * 32, [{"type": "public-key", "id": c.credential_id}], options={"up": False})
        self.assertEqual(self.prompts(), before)
        self.assertEqual(r.auth_data.flags, 0)
        with self.assertRaises(Exception):
            r.verify(b"\0" * 32, c.public_key)

    def test_tampered_key_blocks_everything(self):
        c = self.register()
        self.app.control("tamper")
        before = self.prompts()
        with self.assertRaises((ClientError, CtapError)):
            self.sign_in([c])
        self.assertEqual(self.prompts(), before)

    def test_login_survives_restore_and_backup_flag_is_set(self):
        c = self.register()
        self.assertFalse(self.sign_in([c])[0].flags & AuthenticatorData.FLAG.BS)
        self.app.control("backedup")
        self.app.control("restore")
        self.assertTrue(self.sign_in([c])[0].flags & AuthenticatorData.FLAG.BS)

    def test_reset_is_refused(self):
        with self.assertRaises(CtapError):
            Ctap2(self.dev).reset()


class HidInterop(Interop, unittest.TestCase):
    device = staticmethod(hid_device)

    def test_long_ping(self):
        data = os.urandom(3000)
        self.assertEqual(self.dev.ping(data), data)

    def test_keepalive_while_user_decides(self):
        c = self.register()
        self.app.control("slow")
        seen = []
        Ctap2(self.dev).get_assertion("example.com", b"\0" * 32, [{"type": "public-key", "id": c.credential_id}], on_keepalive=seen.append)
        self.assertIn(2, seen)

    def test_computer_cancels(self):
        c = self.register()
        self.app.control("wait")
        event = threading.Event()
        threading.Timer(0.4, event.set).start()
        with self.assertRaises(CtapError) as e:
            Ctap2(self.dev).get_assertion("example.com", b"\0" * 32, [{"type": "public-key", "id": c.credential_id}], event=event)
        self.assertEqual(e.exception.code, CtapError.ERR.KEEPALIVE_CANCEL)
        self.app.control("approve")
        self.sign_in([c])  # the channel still works


class NfcInterop(Interop, unittest.TestCase):
    device = staticmethod(nfc_device)


if __name__ == "__main__":
    unittest.main(verbosity=2)
