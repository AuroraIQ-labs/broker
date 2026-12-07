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

import collections.abc
import logging

from uds.core import exceptions
from uds.core import types

logger: logging.Logger = logging.getLogger(__name__)


# Executors of the LXD user services and publication that call LXD submit through submit().
#
# A RetryableError raised by an executor reaches the core's _execute_queue()
# (src/uds/core/services/generics/dynamic/userservice.py, and the fixed/ and publication
# equivalents), which answers it with retry_later(): a RETRY queued and FINISHED returned. The op
# checker takes that FINISHED as the end of the whole operation (a destroy reported done with the
# instance left in LXD, a deployment ready with its instance never started, a release with the
# machine never freed). Fixed in core separately; until then such an error is not raised: the
# operation is recorded as pending (each class keeps it in its own _pending StringField), and its
# checker submits it again (resubmit()), where a RetryableError only makes the core check again
# (RUNNING).


def submit(
    operation: types.services.Operation,
    submission: collections.abc.Callable[[], None],
) -> str:
    """
    Executor side: runs "submission". Returns what is pending: "" once submitted, the name of
    "operation" after a RetryableError.
    """
    try:
        submission()
    except exceptions.services.generics.RetryableError as e:
        logger.debug("%s not submitted (%s), left to its checker", operation.name, e)
        return operation.name
    return ""


def resubmit(
    pending: str,
    operation: types.services.Operation,
    submission: collections.abc.Callable[[], None],
) -> bool:
    """
    Checker side: if "operation" is "pending", submits it now and returns True (the caller clears
    its pending operation and returns RUNNING). A RetryableError propagates: the core checks
    again.
    """
    if pending != operation.name:
        return False
    submission()
    return True
