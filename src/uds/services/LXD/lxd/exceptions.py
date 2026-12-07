#
# Copyright (c) 2026 AuroraIQ Cloud Solutions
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
#    * Neither the name of the copyright holder nor the names of its contributors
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
Author: Aymen Frikha, aymen.frikha at auroraiq dot cloud
"""

from uds.core import exceptions


class LXDError(exceptions.services.generics.Error):
    """
    Base of every LXD client error. Not retryable unless a subclass says so.
    """

    status_code: int

    def __init__(self, message: str, status_code: int = 0) -> None:
        super().__init__(message)
        self.status_code = status_code


class LXDConnectionError(LXDError, exceptions.services.generics.RetryableError):
    """
    Transport failure (DNS, TCP, TLS handshake, timeout). Transient, retried by the core.
    """


class LXDAuthError(LXDError, exceptions.services.generics.FatalError):
    """
    401/403: the client certificate is not trusted, or is restricted away from the project.
    Needs an administrator, never retried.
    """


class LXDNotFoundError(LXDError, exceptions.services.generics.NotFoundError):
    """
    404 on the requested object. For an instance this means "already deleted" to the core.
    """


class LXDQuotaError(LXDError, exceptions.services.generics.FatalError):
    """
    The project limits refused the request (limits.instances, limits.cpu, limits.memory,
    limits.disk...). Only an administrator or a deletion frees a limit: never retried.
    """


class LXDAlreadyExistsError(LXDError, exceptions.services.generics.AlreadyExistsError):
    """
    409: an object with the requested name already exists.
    """


class LXDBusyError(LXDError, exceptions.services.generics.RetryableError):
    """
    The object exists but cannot be changed right now (another operation holds it). Retryable.
    """
