###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# Please implement the functions below according to the assignment spec
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str
)

class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        # Feel free to store data as needed in the objects below
        # and modify their structure as you see fit.
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # data for each active connection
        self.certs = {}  # certificates of other users

    def _kdf_root(self, root: bytes, dh: bytes) -> tuple[bytes, bytes]:
        return hkdf(dh, root, "ROOT_CHAIN")
    
    def _kdf_chain(self, chain_key: bytes) -> tuple[bytes, bytes]:
        mk = hmac_to_aes_key(chain_key, "MESSAGE_KEY")
        next_ck = hmac_to_hmac_key(chain_key, "CHAIN_KEY")
        return mk, next_ck

    def _init_root_key(self, peer_pk: bytes) -> bytes:
        dh_out = compute_dh(self.sk, peer_pk)
        return hmac_to_hmac_key(dh_out, "INIT_ROOT_KEY")

    def _init_conn(self, name: str) -> dict:
        if name not in self.certs:
            raise ValueError("Khong co trong danh sach certs")
        
        peer_pk = self.certs[name]["public_key"]
        conn = {
            "root_key": self._init_root_key(peer_pk),
            "my_dh_pair": {
                "public": self.pk,
                "private": self.sk
            },
            "peer_dh_pk": peer_pk,
            "send_chain_key": None,
            "recv_chain_key": None,
            "send_cnt": 0,
            "recv_cnt": 0
        }
        self.conns[name] = conn
        return conn
    
    def _init_send_chain_key(self, conn: dict) -> None: 
        new_dh_pair = generate_eg()
        dh_out = compute_dh(new_dh_pair["private"], conn["peer_dh_pk"])
        conn["root_key"], conn["send_chain_key"] = self._kdf_root(conn["root_key"], dh_out)
        conn["my_dh_pair"] = new_dh_pair
        conn["send_cnt"] = 0

    def _encrypt_key_for_gov(self, mk: bytes) -> tuple[bytes, tuple[bytes, bytes], bytes]: 
        gov_pair = generate_eg()
        gov_shared = compute_dh(gov_pair["private"], self.gov_public_key)
        gov_aes_key = hmac_to_aes_key(gov_shared, gov_encryption_data_str)
        iv_gov = gen_random_salt()
        c_gov = encrypt_with_gcm(gov_aes_key, mk, iv_gov)
        return gov_pair["public"], c_gov, iv_gov
    
    def _dh_ratchet_receive(self, conn: dict, peer_dh_pk: bytes) -> None:
        dh_out = compute_dh(conn["my_dh_pair"]["private"], peer_dh_pk)
        conn["root_key"], conn["recv_chain_key"] = self._kdf_root(conn["root_key"], dh_out)
        conn["peer_dh_pk"] = peer_dh_pk
        conn["recv_cnt"] = 0

        new_dh_pair = generate_eg()
        dh_out = compute_dh(new_dh_pair["private"], conn["peer_dh_pk"])
        conn["root_key"], conn["send_chain_key"] = self._kdf_root(conn["root_key"], dh_out)
        conn["my_dh_pair"] = new_dh_pair
        conn["send_cnt"] = 0
    

    def generate_certificate(self, username: str) -> dict:
        """
        Generate a certificate to be stored with the certificate authority.
        The certificate must contain the field "username".

        Inputs:
            username: str

        Returns:
            certificate: dict
        """
        self.username = username
        key_gen = generate_eg()
        self.pk = key_gen["public"]
        self.sk= key_gen["private"]
        certificate = {
            "username": username,
            "public_key": self.pk
        }
        self.certificate = certificate 
        return certificate


    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """
        Receive and store another user's certificate.

        Inputs:
            certificate: dict
            signature: bytes

        Returns:
            None
        """
        if "username" not in certificate or "public_key" not in certificate:
            raise ValueError("sai định dạng")

        cert_str = str(certificate)
        valid = verify_with_ecdsa(self.ca_public_key, cert_str, signature)
        if not valid:
            raise ValueError("Tampering detected!")
        
        username = certificate["username"]
        self.certs[username] = certificate


    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.

        Inputs:
            name: str
            plaintext: str

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        if name not in self.certs:
            raise ValueError("Chua co certificate cua nguoi any")
        conn = self.conns.get(name)
        if conn is None: 
            conn = self._init_conn(name)
        
        if conn["send_chain_key"] is None:
            self._init_send_chain_key(conn)

        mk, next_ck = self._kdf_chain(conn["send_chain_key"])
        conn["send_chain_key"] = next_ck

        recv_iv = gen_random_salt()
        v_gov, c_gov, iv_gov = self._encrypt_key_for_gov(mk)

        header = {
            "sender": self.username,
            "recipient": name,
            "dh_public": conn["my_dh_pair"]["public"],
            "n": conn["send_cnt"],
            "receiver_iv": recv_iv,
            "v_gov": v_gov,
            "c_gov": c_gov,
            "iv_gov": iv_gov

        }
        ciphertext = encrypt_with_gcm(mk, plaintext, recv_iv, str(header))
        conn["send_cnt"] += 1
        return header, ciphertext


    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))

        Returns:
            plaintext: str
        """
        header, ciphertext = message
        if header.get("recipient") != self.username:
            raise ValueError("Không đúng người nhận")
        if header.get("sender") != name:
            raise ValueError("sai người gửi")
        if "dh_public" not in header or "receiver_iv" not in header:
            raise ValueError("sai object")
        
        conn = self.conns.get(name)
        if conn is None: 
            conn = self._init_conn(name)
        peer_dh_pk = header["dh_public"]
        if conn["peer_dh_pk"] != peer_dh_pk:
            self._dh_ratchet_receive(conn, peer_dh_pk)

        if conn["recv_chain_key"] is None:
            raise ValueError("Chua co receive chain key")
        
        message_key, next_chain_key = self._kdf_chain(conn["recv_chain_key"])
        plaintext = decrypt_with_gcm(message_key, ciphertext, header["receiver_iv"], str(header))

        conn["recv_chain_key"] = next_chain_key
        conn["recv_cnt"] += 1
        
        return plaintext