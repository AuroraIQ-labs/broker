#
# Copyright (c) 2012-2025 Virtual Cable S.L.
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
#
#    * Redistributions of source code must retain the above copyright notice,
#      this list of conditions and the following disclaimer.
#    * Redistributions in binary form must reproduce the above copyright notice,
#      this list of conditions and the following disclaimer in the documentation
#      and/or other materials provided with the distribution.
#    * Neither the name of Virtual Cable S.L. nor the names of its contributors
#      may be used to endorse or promote products derived from this software
#      without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

"""
Author: Adolfo Gómez, dkmaster at dkmon dot com
"""

import base64
import codecs
import collections.abc
import contextlib
import hashlib
import logging
import pickle  # nosec: This is e controled pickle use
import pickletools
import typing

from django.db import models
from django.db import transaction

from uds.models.storage import Storage as DBStorage

logger: logging.Logger = logging.getLogger(__name__)

MARK = "_mgb_"


def _old_calculate_key(owner: bytes, key: bytes) -> str:
    h = hashlib.md5(usedforsecurity=False)
    h.update(owner)
    h.update(key)
    return h.hexdigest()


def _calculate_key(owner: bytes, key: bytes) -> str:
    h = hashlib.sha256(usedforsecurity=False)
    h.update(owner)
    h.update(key)
    return h.hexdigest()


def _encode_value(key: str, value: typing.Any) -> str:
    return base64.b64encode(pickle.dumps((MARK, key, value))).decode()


def _decode_value(dbk: str, value: str | None) -> tuple[str, typing.Any]:
    if value:
        try:
            v = pickle.loads(base64.b64decode(value.encode()))  # nosec: This is e controled pickle loading
            if isinstance(v, tuple) and v[0] == MARK:
                return typing.cast(tuple[str, typing.Any], v[1:])
            # Fix value so it contains also the "key" (in this case, the original key is lost, we have only the hash value...)
            return ("#" + dbk, typing.cast(typing.Any, v))
        except Exception:
            try:
                return ("#" + dbk, base64.b64decode(value.encode()).decode())
            except Exception as e:
                logger.warning("Unknown decodeable value: %s (%s)", value, e)
    return ("", None)


class StorageAsDict(collections.abc.MutableMapping[str, typing.Any]):
    """
    Accesses storage as dictionary. Much more convenient that old method
    """

    class DBBasedItemsView(collections.abc.ItemsView[str, typing.Any]):
        _storage: "StorageAsDict"

        def __init__(self, storage: "StorageAsDict"):
            self._storage = storage

        @typing.override
        def __contains__(self, key: object) -> bool:
            return key in self._storage

        @typing.override
        def __iter__(self) -> collections.abc.Iterator[tuple[str, typing.Any]]:
            return self._storage.items_iter()

        @typing.override
        def __len__(self) -> int:
            return len(self._storage)

    class DBBasedKeysView(collections.abc.KeysView[str]):
        _storage: "StorageAsDict"

        def __init__(self, storage: "StorageAsDict"):
            self._storage = storage

        @typing.override
        def __contains__(self, key: object) -> bool:
            return key in self._storage

        @typing.override
        def __iter__(self) -> collections.abc.Iterator[str]:
            return self._storage.keys_iter()

        @typing.override
        def __len__(self) -> int:
            return len(self._storage)

    class DBBasedValuesView(collections.abc.ValuesView[typing.Any]):
        _storage: "StorageAsDict"

        def __init__(self, storage: "StorageAsDict"):
            self._storage = storage

        @typing.override
        def __contains__(self, value: object) -> bool:
            return value in self._storage.values_iter()

        @typing.override
        def __iter__(self) -> collections.abc.Iterator[typing.Any]:
            return self._storage.values_iter()

        @typing.override
        def __len__(self) -> int:
            return len(self._storage)

    _group: str
    _owner: str
    _atomic: bool

    def __init__(
        self,
        owner: str,
        group: str | None,
        atomic: bool = False,
    ) -> None:
        """Initializes an storage as dict accesor

        Args:
            owner (str): owner of the storage
            group (typing.Optional[str]): group for this dict
            atomic (bool, optional): if True, operations with DB will be atomic
            compat (bool, optional): if True, keys will be SAVED with old format
                                     (that is, without the key) so it can be read by old api
        """
        self._group = group or ""
        self._owner = owner
        self._atomic = atomic  # Not used right now, maybe removed

    def _db(self, *, skip_locked: bool = False) -> "models.QuerySet[DBStorage] | models.Manager[DBStorage]":
        if self._atomic:
            if skip_locked:
                # NOTE: add skip_locked (as select_for_update(...) argument) ASAP (mariadb 10.6+)
                pass
            return DBStorage.objects.select_for_update()

        return DBStorage.objects

    def _filtered(self, *, skip_locked: bool = False) -> "models.QuerySet[DBStorage]":
        fltr_params = {"owner": self._owner}
        if self._group:
            fltr_params["attr1"] = self._group
        return typing.cast(
            "models.QuerySet[DBStorage]", self._db(skip_locked=skip_locked).filter(**fltr_params)
        )

    def _key(self, key: str, old_method: bool = False) -> str:
        if key[0] == "#":
            # Compat with old db key
            return key[1:]
        if not old_method:
            return _calculate_key(self._owner.encode(), key.encode())
        return _old_calculate_key(self._owner.encode(), key.encode())

    @typing.override
    def __getitem__(self, key: str) -> typing.Any:
        if not isinstance(key, str):  # pyright: ignore reportUnnecessaryIsInstance
            raise TypeError(f"Key must be str, {type(key)} found")

        # First, try new key, and, if needed, old key
        # If old key is found, it will be updated to new key
        for use_old_method in (False, True):
            db_key = self._key(key, old_method=use_old_method)
            try:
                c: DBStorage = self._db().get(pk=db_key)
                if c.owner != self._owner:  # Maybe a key collision,
                    logger.error("Key collision detected for key %s", key)
                    return None
                _, value = _decode_value(db_key, c.data)
                if use_old_method:
                    # Update key on db
                    c.delete()
                    DBStorage.objects.create(key=self._key(key), owner=self._owner, data=c.data, attr1=c.attr1)
                return value
            except DBStorage.DoesNotExist:
                pass
        return None

    @typing.override
    def __setitem__(self, key: str, value: typing.Any) -> None:
        if not isinstance(key, str):  # pyright: ignore reportUnnecessaryIsInstance
            raise TypeError(f"Key must be str type, {type(key)} found")

        dbk = self._key(key)
        data = _encode_value(key, value)
        # ignores return value, we don't care if it was created or updated
        DBStorage.objects.update_or_create(
            key=dbk, defaults={"data": data, "attr1": self._group, "owner": self._owner}
        )

    @typing.override
    def __delitem__(self, key: str) -> None:
        dbk = self._key(key)
        DBStorage.objects.filter(key=dbk).delete()

    @typing.override
    def __iter__(self) -> collections.abc.Iterator[str]:
        """
        Iterates through keys
        """
        return iter(_decode_value(i.key, i.data)[0] for i in self._filtered())

    @typing.override
    def __contains__(self, key: object) -> bool:
        if isinstance(key, str):
            return self._filtered().filter(key=self._key(key)).exists()
        return False

    @typing.override
    def __len__(self) -> int:
        return self._filtered().count()

    def items_iter(self) -> collections.abc.Iterator[tuple[str, typing.Any]]:
        return iter(_decode_value(i.key, i.data) for i in self._filtered())

    def keys_iter(self) -> collections.abc.Iterator[str]:
        return iter(_decode_value(i.key, i.data)[0] for i in self._filtered())

    def values_iter(self) -> collections.abc.Iterator[typing.Any]:
        return iter(_decode_value(i.key, i.data)[1] for i in self._filtered())

    def unlocked_items(self) -> collections.abc.Iterator[tuple[str, typing.Any]]:
        return iter(_decode_value(i.key, i.data) for i in self._filtered(skip_locked=True))

    # Optimized methods, avoid re-reading from DB
    @typing.override
    def items(self) -> collections.abc.ItemsView[str, typing.Any]:
        return StorageAsDict.DBBasedItemsView(self)

    @typing.override
    def keys(self) -> collections.abc.KeysView[str]:
        return StorageAsDict.DBBasedKeysView(self)

    @typing.override
    def values(self) -> collections.abc.ValuesView[typing.Any]:
        return StorageAsDict.DBBasedValuesView(self)

    @typing.override
    def get(self, key: str, default: typing.Any = None) -> typing.Any:
        return self[key] or default

    def delete(self, key: str) -> None:
        self.__delitem__(key)  # pylint: disable=unnecessary-dunder-call

    @typing.override
    def clear(self) -> None:
        self._filtered().delete()  # Removes all keys

    # Custom utility methods
    @property
    def group(self) -> str:
        return self._group or ""

    @group.setter
    def group(self, value: str) -> None:
        self._group = value or ""


class Storage:
    _owner: str
    _bownwer: bytes

    def __init__(self, owner: str | bytes):
        if isinstance(owner, bytes):
            self._owner = owner.decode("utf-8")
            self._bowner = owner
        elif isinstance(owner, str):  # pyright: ignore reportUnnecessaryIsInstance  Wants to ensure that it is a string no runtime error
            self._owner = owner
            self._bowner = owner.encode("utf8")
        else:
            raise TypeError(f"Owner must be str or bytes, {type(owner)} found")

    def get_key(self, key: str | bytes, old_method: bool = False) -> str:
        bkey: bytes = key.encode("utf8") if isinstance(key, str) else key
        if not old_method:
            return _calculate_key(self._bowner, bkey)
        return _old_calculate_key(self._bowner, bkey)

    def save_to_db(
        self,
        skey: str | bytes,
        data: typing.Any,
        attr1: str | None = None,
    ) -> None:
        # If None is to be saved, remove
        if not data:
            self.remove(skey)
            return

        key = self.get_key(skey)
        if isinstance(data, str):
            data = data.encode("utf-8")
        data_encoded = base64.b64encode(data).decode()
        attr1 = attr1 or ""
        try:
            DBStorage.objects.create(owner=self._owner, key=key, data=data_encoded, attr1=attr1)
        except Exception:
            with transaction.atomic():
                DBStorage.objects.filter(key=key).select_for_update().update(
                    owner=self._owner, data=data_encoded, attr1=attr1
                )  # @UndefinedVariable

    def put(self, skey: str | bytes, data: typing.Any) -> None:
        return self.save_to_db(skey, data)

    def save_pickled(
        self,
        skey: str | bytes,
        data: typing.Any,
        attr1: str | None = None,
    ) -> None:
        return self.save_to_db(
            skey,
            pickletools.optimize(
                pickle.dumps(
                    data,
                    protocol=-1,
                )
            ),
            attr1,
        )

    def update_to_db(
        self,
        skey: str | bytes,
        data: typing.Any,
        attr1: str | None = None,
    ) -> None:
        self.save_to_db(skey, data, attr1)

    def read_from_db(self, skey: str | bytes, from_pickle: bool = False) -> str | bytes | None:
        for use_old_method in (False, True):
            try:
                key = self.get_key(skey, old_method=use_old_method)
                c: DBStorage = DBStorage.objects.get(pk=key)  # @UndefinedVariable
                val = base64.b64decode(c.data.encode())
                # if old key is used, update it to new key
                if use_old_method:
                    # Remove and re-create with new key
                    c.delete()
                    DBStorage.objects.create(
                        key=self.get_key(skey), owner=self._owner, data=c.data, attr1=c.attr1
                    )

                if from_pickle:
                    return val

                try:
                    return val.decode("utf-8")  # Tries to encode in utf-8
                except Exception:
                    return val
            except DBStorage.DoesNotExist:
                pass
        return None

    def read(self, skey: str | bytes) -> str | bytes | None:
        return self.read_from_db(skey)

    def read_string(self, skey: str | bytes) -> str | None:
        data = self.read(skey)
        if isinstance(data, bytes):
            return data.decode("utf-8")
        return data

    def read_bytes(self, skey: str | bytes) -> bytes | None:
        data = self.read(skey)
        if isinstance(data, str):
            return data.encode("utf-8")
        return data

    def read_pickled(self, skey: str | bytes) -> typing.Any:
        v = self.read_from_db(skey, True)
        if v:
            return pickle.loads(typing.cast(bytes, v))  # nosec: This is e controled pickle loading
        return None

    def update_pickled(
        self,
        skey: str | bytes,
        updater: collections.abc.Callable[[typing.Any], typing.Any],
    ) -> typing.Any:
        """Atomically read-modify-write a pickled value.

        The read and the write are serialized against concurrent writers of the
        same key with a row lock (select_for_update inside a transaction):
        ``updater`` receives the current value (or None if absent) and returns
        the new one; returning None removes the entry. When the entry does not
        exist and two writers race to create it, the loser retries with the
        winner's row locked, so no update is lost. Returns the new value.
        """
        key = self.get_key(skey)
        for _attempt in range(5):
            try:
                with transaction.atomic():
                    try:
                        row = DBStorage.objects.select_for_update().get(pk=key)
                    except DBStorage.DoesNotExist:
                        row = None
                    current: typing.Any = None
                    if row is not None:
                        try:
                            current = pickle.loads(  # nosec: controlled pickle loading
                                codecs.decode(row.data.encode(), "base64")
                            )
                        except Exception:
                            current = None
                    new_value = updater(current)
                    if new_value is None:
                        if row is not None:
                            row.delete()
                        return None
                    data_encoded = base64.b64encode(
                        pickle.dumps(new_value, protocol=pickle.HIGHEST_PROTOCOL)
                    ).decode()
                    if row is not None:
                        row.data = data_encoded
                        row.save(update_fields=["data"])
                    else:
                        try:
                            # Savepoint: a pk race with a concurrent creator only
                            # rolls back this create, not the outer transaction
                            with transaction.atomic():
                                DBStorage.objects.create(
                                    owner=self._owner, key=key, data=data_encoded, attr1=""
                                )
                        except Exception:
                            logger.info("Storage key %s created concurrently, retrying update", key)
                            continue  # lost the create race: retry with the winner's row locked
                    return new_value
            except Exception:  # nosec: retried below, bounded
                logger.info("Storage update of key %s conflicted, retrying", key)
                continue
        # Could not serialize after the retries (extreme contention): fall back
        # to a plain (possibly racy) write so the failure is still recorded
        fallback = updater(self.read_pickled(skey))
        if fallback is None:
            self.remove(skey)
        else:
            self.save_pickled(skey, fallback)
        return fallback

    def read_pickle_by_attr1(self, attr1: str, for_update: bool = False) -> typing.Any:
        try:
            query = DBStorage.objects.filter(owner=self._owner, attr1=attr1)
            if for_update:
                query = query.select_for_update()
            return pickle.loads(  # nosec: This is e controled pickle loading
                codecs.decode(query[0].data.encode(), "base64")
            )  # @UndefinedVariable
        except Exception:
            return None

    def remove(self, skey: collections.abc.Iterable[str | bytes] | str | bytes) -> None:
        keys: collections.abc.Iterable[str | bytes]
        if isinstance(skey, (str, bytes)):
            keys = [skey]
        else:
            keys = skey  # typing.cast('collections.abc.Iterable[str|bytes]', skey)

        try:
            # Process several keys at once
            DBStorage.objects.filter(key__in=[self.get_key(k) for k in keys]).delete()
        except Exception:  # nosec: Not interested in processing exceptions, just ignores it
            pass

    @contextlib.contextmanager
    def as_dict(
        self,
        group: str | None = None,
        atomic: bool = False,
    ) -> collections.abc.Generator[StorageAsDict]:
        if atomic:
            with transaction.atomic():
                yield StorageAsDict(self._owner, group=group, atomic=True)
        else:
            yield StorageAsDict(self._owner, group=group, atomic=False)

    def search_by_attr1(self, attr1: collections.abc.Iterable[str] | str) -> collections.abc.Iterable[bytes]:
        if isinstance(attr1, str):
            query = DBStorage.objects.filter(owner=self._owner, attr1=attr1)  # @UndefinedVariable
        else:
            query = DBStorage.objects.filter(owner=self._owner, attr1__in=attr1)  # @UndefinedVariable

        for v in query:
            yield codecs.decode(v.data.encode(), "base64")

    def filter(
        self, attr1: str | None = None, for_update: bool = False
    ) -> collections.abc.Iterable[tuple[str, bytes, "str|None"]]:
        if attr1 is None:
            query = DBStorage.objects.filter(owner=self._owner)  # @UndefinedVariable
        else:
            query = DBStorage.objects.filter(owner=self._owner, attr1=attr1)  # @UndefinedVariable

        if for_update:
            query = query.select_for_update()

        for v in query:  # @UndefinedVariable
            yield (v.key, codecs.decode(v.data.encode(), "base64"), v.attr1)

    def filter_unpickle_by_attr(
        self, attr1: str | None = None, for_update: bool = False
    ) -> collections.abc.Iterable[tuple[str, typing.Any, "str|None"]]:
        for v in self.filter(attr1, for_update):
            yield (v[0], pickle.loads(v[1]), v[2])  # nosec: secure pickle load

    def clear(self) -> None:
        Storage.delete(self._owner)

    @staticmethod
    def delete(owner: str) -> None:
        DBStorage.objects.filter(owner=owner).delete()
