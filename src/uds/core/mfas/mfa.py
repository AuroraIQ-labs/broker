# pylint: disable=unused-argument  # this has a lot of "default" methods, so we need to ignore unused arguments most of the time

#
# Copyright (c) 2022 Virtual Cable S.L.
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
Author: Andres Schumann, aschumann at virtualcable dot es
"""

import collections.abc
import datetime
import enum
import hashlib
import logging
import random
import typing

from django.utils.translation import gettext
from django.utils.translation import gettext_noop as _

from uds import models
from uds.core import consts, exceptions
from uds.core import types
from uds.core.module import Module
from uds.core.ui import gui
from uds.core.util import config
from uds.core.util.model import sql_now

if typing.TYPE_CHECKING:
    from uds.core.environment import Environment
    from uds.core.types.requests import ExtendedHttpRequest

logger: logging.Logger = logging.getLogger(__name__)

# MFA flow:
# 1.- User logs in
# 2.- If user has no MFA, login is allowed
# 3.- If remember_device (stored on DB) is active, and the remember_device cookie is valid, login is allowed
# 4.- If user has MFA, and remember_device is not active, or the cookie is not valid, MFA is requested
# 5.- The MFA identifier is requested to the authenticator (phone, email, etc).
#     - If the identifier is empty, "allow_login_without_identifier" method form MFA is called and processed acordly
#       - If the method returns True, login is allowed
#       - If the method returns False, login is denied
#       - If the method returns None, the MFA is processed with an empty identifier
# 6.- The process method is called, and the MFA code is sent to the user (or whatever the MFA method does)
#     - If returns MFA.RESULT.OK, the MFA code was sent, the MFA form is shown to the user with:
#       - The label of the field to enter the MFA code (label method)
#       - The HTML to be shown below the MFA code form (html method)
#     - If returns MFA.RESULT.ALLOWED, the MFA code was not sent, the user does not need to enter the MFA code, login is done
#     - If raises an error, the MFA code was not sent, and the user is shown an error
# 7.- The user enters the MFA code, and POSTs the form
# 8.- The validate method is called with the MFA code and rest of parameters
#     - If the code is valid, the user is allowed to login (returns)
#     - If the code is not valid, an exception of type 'exceptions.auth.MFAError' is raised
#        - The exception message will be shown to the user
#        - The MFA code will be retried config.GlobalConfig.MAX_LOGIN_TRIES times at most
# 9.- If the user is allowed to login, the remember_device cookie is set if the user has checked the remember_device checkbox
#     (this part is in fact done by the login view, but it's part of the MFA flow, just to remember it here)


# Note: if the MFA process takes too long, the user will be redirected to the login page, and the process will start again


class LoginAllowed(enum.StrEnum):
    """
    This enum is used to know if the MFA code was sent or not.
    """

    ALLOWED = "0"
    DENIED = "1"
    ALLOWED_IF_IN_NETWORKS = "2"
    DENIED_IF_IN_NETWORKS = "3"

    @staticmethod
    def check_ip_allowed(
        request: "ExtendedHttpRequest", networks: collections.abc.Iterable[str] | None = None
    ) -> bool:
        if networks is None:
            return True  # No network restrictions, so we allow
        return any(i.contains(request.ip) for i in models.Network.objects.filter(uuid__in=list(networks)))

    @staticmethod
    def check_action(
        action: "LoginAllowed|str",
        request: "ExtendedHttpRequest",
        networks: collections.abc.Iterable[str] | None = None,
    ) -> bool:

        if not isinstance(action, LoginAllowed):
            action = LoginAllowed(action)

        return {
            LoginAllowed.ALLOWED: True,
            LoginAllowed.DENIED: False,
            LoginAllowed.ALLOWED_IF_IN_NETWORKS: LoginAllowed.check_ip_allowed(request, networks),
            LoginAllowed.DENIED_IF_IN_NETWORKS: not LoginAllowed.check_ip_allowed(request, networks),
        }.get(action, False)

    @staticmethod
    def choices(include_global_allowance: bool = True) -> list[types.ui.ChoiceItem]:
        result = (
            [
                gui.choice_item(LoginAllowed.ALLOWED.value, gettext("Allow user login")),
                gui.choice_item(LoginAllowed.DENIED.value, gettext("Deny user login")),
            ]
            if include_global_allowance
            else []
        )
        result.extend(
            [
                gui.choice_item(
                    LoginAllowed.ALLOWED_IF_IN_NETWORKS.value,
                    gettext("Allow user to login if it IP is in the networks list"),
                ),
                gui.choice_item(
                    LoginAllowed.DENIED_IF_IN_NETWORKS.value,
                    gettext("Deny user to login if it IP is in the networks list"),
                ),
            ]
        )
        return result

    @staticmethod
    def network_choices() -> list[types.ui.ChoiceItem]:
        return [gui.choice_item(v.uuid, v.name) for v in models.Network.objects.all().order_by("name")]


class MFA(Module):
    """
    this class provides an abstraction of a Multi Factor Authentication
    """

    # informational related data
    # : Name of type, used at administration interface to identify this
    # : notifier type (e.g. "Email", "SMS", etc.)
    # : This string will be translated when provided to admin interface
    # : using gettext, so you can mark it as "_" at derived classes (using gettext_noop)
    # : if you want so it can be translated.
    type_name: typing.ClassVar[str] = _("Base MFA")

    # : Name of type used by Managers to identify this type of service
    # : We could have used here the Class name, but we decided that the
    # : module implementator will be the one that will provide a name that
    # : will relation the class (type) and that name.
    type_type: typing.ClassVar[str] = "baseMFA"

    # : Description shown at administration level for this authenticator.
    # : This string will be translated when provided to admin interface
    # : using gettext, so you can mark it as "_" at derived classes (using gettext_noop)
    # : if you want so it can be translated.
    type_description: typing.ClassVar[str] = _("Base MFA")

    # : Icon file, used to represent this authenticator at administration interface
    # : This file should be at same folder as this class is, except if you provide
    # : your own :py:meth:uds.core.module.BaseModule.icon method.
    icon_file: typing.ClassVar[str] = "mfa.png"

    _db_obj: "models.MFA|None" = None

    class RESULT(enum.IntEnum):
        """
        This enum is used to know if the MFA code was sent or not.
        """

        OK = 1
        ALLOWED = 2

    def __init__(self, environment: "Environment", values: types.core.ValuesType):
        super().__init__(environment, values)
        self.initialize(values)

    def initialize(self, values: types.core.ValuesType) -> None:
        """
        This method will be invoked from __init__ constructor.
        This is provided so you don't have to provide your own __init__ method,
        and invoke base methods.
        This will get invoked when all initialization stuff is done

        Args:
            values: If values is not none, this object is being initialized
            from administration interface, and not unmarshal will be done.
            If it's None, this is initialized internally, and unmarshal will
            be called after this.

        Default implementation does nothing
        """

    @typing.override
    def db_obj(self) -> "models.MFA":
        """
        Returns the database object for this provider
        """
        if self._db_obj is None:
            if not self.get_uuid():
                return models.MFA.null()
            self._db_obj = models.MFA.objects.get(uuid__iexact=self.get_uuid())

        return self._db_obj

    def label(self) -> str:
        """
        This method will be invoked from the MFA form, to know the human name of the field
        that will be used to enter the MFA code.
        """
        return "MFA Code"

    def html(self, request: "ExtendedHttpRequest", userid: str, username: str) -> str:
        """
        This method will be invoked from the MFA form, to know the HTML that will be presented
        to the user below the MFA code form.

        Args:
            userid: Id of the user that is requesting the MFA code
            request: Request object, so you can get more information

        Returns:
            HTML to be presented to the user along with the MFA code form
        """
        return ""

    def allow_login_without_identifier(self, request: "ExtendedHttpRequest") -> bool | None:
        """
        If this method returns True, an user that has no "identifier" is allowed to login without MFA
        Returns:
            True: If an user that has no "identifier" is allowed to login without MFA
            False: If an user that has no "identifier" is not allowed to login without MFA
            None: Process request, let the class decide if the user is allowed to login without MFA
        """
        return True

    def send_code(
        self,
        request: "ExtendedHttpRequest",
        userid: str,
        username: str,
        identifier: str,
        code: str,
    ) -> "MFA.RESULT":
        """
        This method will be invoked from "process" method, to send the MFA code to the user.
        If returns MFA.RESULT.OK, the MFA code was sent.
        If returns MFA.RESULT.ALLOW, the MFA code was not sent, the user does not need to enter the MFA code.
        If raises an error, the MFA code was not sent, and the user needs to enter the MFA code.
        """
        logger.error("MFA.sendCode not implemented")
        raise exceptions.auth.MFAError("MFA.sendCode not implemented")

    @staticmethod
    def _new_code() -> str:
        return "".join(random.SystemRandom().choices("0123456789", k=6))

    def _get_data(self, userid: str) -> tuple[datetime.datetime, str] | None:
        """
        Internal method to get the pending code: (issued_at, code)
        """
        data = self.storage.read_pickled(userid)
        if not data:
            return None
        issued_at, code, *_rest = data
        return issued_at, code

    def _remove_data(self, userid: str) -> None:
        """
        Internal method to remove the pending code (the attempts budget is kept)
        """
        self.storage.remove(userid)

    def _put_data(self, userid: str, code: str) -> None:
        """
        Internal method to store a freshly issued code
        """
        # Storage creates first and updates on conflict, which breaks an outer transaction;
        # removing the old record first keeps the write a plain insert.
        self.storage.remove(userid)
        self.storage.save_pickled(userid, (sql_now(), code))

    @staticmethod
    def _budget_key(userid: str) -> str:
        return "mfa-attempts:" + userid

    def _budget_from_data(self, data: typing.Any) -> int | None:
        """Spent budget from a stored (failed_attempts, last_failure) record.

        Returns the still-unexpired spent count, or None when the budget has
        been reset (expired lock or no record).
        """
        if not data:
            return None
        failed_attempts, last_failure = data
        if int(failed_attempts) < config.GlobalConfig.MAX_LOGIN_TRIES.as_int():
            return int(failed_attempts)
        if (
            last_failure is not None
            and last_failure + datetime.timedelta(seconds=consts.auth.MFA_LOCK_SECONDS) > sql_now()
        ):
            return int(failed_attempts)
        return None

    def _budget(self, userid: str) -> int:
        """
        Failed attempts spent by the user on this provider.

        The budget lives apart from the code and is per user and provider: a new code does not
        reset it, and nothing else does except a success or the end of the lock. Once spent,
        it blocks for consts.auth.MFA_LOCK_SECONDS after the last failure, then it starts again.
        """
        return self._budget_from_data(self.storage.read_pickled(self._budget_key(userid))) or 0

    def _check_budget(self, userid: str) -> None:
        """
        Raises if the budget is spent. The pending code, if any, is voided.
        """
        if self._budget(userid) >= config.GlobalConfig.MAX_LOGIN_TRIES.as_int():
            self._remove_data(userid)
            raise exceptions.auth.MFAError("Too many invalid MFA code attempts")

    def _record_failure(self, userid: str) -> None:
        """
        Counts a failed code. When it spends the budget, the pending code is voided and this raises.
        Providers that validate on their own (TOTP, RADIUS) call it on every rejected code.

        The read-modify-write is serialized through Storage.update_pickled
        (row lock inside a transaction), so concurrent failures of the same
        user each count (no lost updates).
        """

        def _bump(data: typing.Any) -> tuple[int, datetime.datetime]:
            return (self._budget_from_data(data) or 0) + 1, sql_now()

        new_data = self.storage.update_pickled(self._budget_key(userid), _bump)
        failed_attempts = int(new_data[0])
        if failed_attempts >= config.GlobalConfig.MAX_LOGIN_TRIES.as_int():
            self._remove_data(userid)
            raise exceptions.auth.MFAError("Too many invalid MFA code attempts")

    def _forget_budget(self, userid: str) -> None:
        """
        Called on a valid code: the attempts start again from zero.
        """
        self.storage.remove(self._budget_key(userid))

    def process(
        self,
        request: "ExtendedHttpRequest",
        userid: str,
        username: str,
        identifier: str,
        validity: int | None = None,
    ) -> "MFA.RESULT":
        """
        This method will be invoked from the MFA form, to send the MFA code to the user.
        The identifier where to send the code, will be obtained from "mfaIdentifier" method.
        Default implementation generates a random code and sends invokes "sendCode" method.

        If returns MFA.RESULT.OK, the MFA code was sent.
        If returns MFA.RESULT.ALLOW, the MFA code was not sent, the user does not need to enter the MFA code.
        If raises an error, the MFA code was not sent, and the user needs to enter the MFA code.

        Args:
            request: The request object
            userid: An unique, non authenticator dependant, id for the user (at this time, it's sha3_256 of user + authenticator)
            username: The user name, the one used to login
            identifier: The identifier where to send the code (phone, email, etc)
            validity: The validity of the code in seconds. If None, the default value will be used.

        Returns:
            MFA.RESULT.OK if the code was already sent
            MFA.RESULT.ALLOW if the user does not need to enter the MFA code (i.e. fail to send the code)
            Raises an error if the code was not sent and was required to be sent
        """
        self._check_budget(userid)

        validity = validity if validity is not None else 0
        try:
            state = self._get_data(userid)
            if (
                state
                and state[0]
                and state[1]
                and validity
                and state[0] + datetime.timedelta(seconds=validity) > sql_now()
            ):
                # if we have a stored code, check if it's still valid;
                # if it's still valid, just return without sending a new one
                return MFA.RESULT.OK
        except Exception:
            # Unreadable stored code: a new one is issued below
            logger.warning("Unreadable MFA code for user, issuing a new one")

        # Generate a 6 digit code (0-9)
        code = self._new_code()
        logger.debug("Generated OTP is %s", code)

        # Send the code to the user
        # May raise an exception if the code was not sent and is required to be sent
        # pylint: disable=assignment-from-no-return
        result = self.send_code(request, userid, username, identifier, code)

        # Store the code. The attempts budget is not touched: a new code does not reset it
        self._put_data(userid, code)

        return result

    def validate(
        self,
        request: "ExtendedHttpRequest",
        userid: str,
        username: str,
        identifier: str,
        code: str,
        validity: int | None = None,
    ) -> None:
        """
        If this method is provided by an authenticator, the user will be allowed to enter a MFA code
        You must raise an "exceptions.MFAError" if the code is not valid.

        Args:
            request: The request object
            userid: An unique, non authenticator dependant, id for the user (at this time, it's sha3_256 of user + authenticator)
            username: The user name, the one used to login
            identifier: The identifier where to send the code (phone, email, etc)
            code: The code entered by the user
            validity: The validity of the code in seconds. If None, the default value will be used.

        Returns:
            None if the code is valid
            Raises an error if the code is not valid ("exceptions.MFAError")

        Note:
            The user id is provided so you can store user related data in a persistent way, if needed.
            This user id will always be the same for the same user on same MFA authenticator.
            In case the user is removed from db an recreated, the user id will be different.
            (this is a desired behaviour, as the user is different, even if the name is the same)
        """
        self._check_budget(userid)
        try:
            err = _("Invalid MFA code")

            state = self._get_data(userid)
            if state is None or not state[1]:
                self._record_failure(userid)
                raise exceptions.auth.MFAError(err)
            issued_at, stored_code = state

            validity = validity if validity is not None else 0
            if validity > 0 and issued_at + datetime.timedelta(seconds=validity) < sql_now():
                # Expired code: it is voided, the attempts are kept
                self._remove_data(userid)
                raise exceptions.auth.MFAError("MFA Code expired")

            if stored_code == code:
                # Valid code: forget the code and the attempts
                self._remove_data(userid)
                self._forget_budget(userid)
                return

            self._record_failure(userid)
            raise exceptions.auth.MFAError(err)
        except Exception as e:
            # Any error means invalid code
            err = str(e)

        raise exceptions.auth.MFAError(err)

    def reset_data(
        self,
        userid: str,
    ) -> None:
        """
        This method allows to reset the MFA state of an user.
        Normally, this will do nothing, but for persistent MFA data (as Google Authenticator), this will remove the data.
        """

    @staticmethod
    def get_user_unique_id(user: "models.User") -> str:
        """
        Composes an unique, mfa dependant, id for the user (at this time, it's sha3_256 of user + mfa)

        Args:
            user: User to get the unique id for

        Returns:
            Unique id for the user
        """
        mfa = user.manager.mfa
        if not mfa:
            raise exceptions.auth.MFAError("MFA is not enabled")

        return hashlib.sha3_256((user.name + (user.uuid or "") + mfa.uuid).encode()).hexdigest()
