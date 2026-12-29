"""
title: CR API Tool
author: GLD - SA Section
requirements: pyzipper
"""

import re
import os
import io
import ssl
import json
import httpx
import base64
import string
import secrets
import inspect
import hashlib
import asyncio
import pyzipper
from typing import List
from pathlib import Path
from functools import wraps
from datetime import datetime
from zoneinfo import ZoneInfo
from filelock import FileLock
from pydantic import BaseModel, Field
from typing import Union, Optional, Any
from fastapi.responses import HTMLResponse
from requests.exceptions import JSONDecodeError

ssl_context = ssl.create_default_context()
ssl_context.load_verify_locations(cafile="/app/backend/data/certs/intranet.crt")
ssl_context.load_verify_locations(cafile="/app/backend/data/certs/iscca_root.crt")


class Tools:
    KEYS_TO_BE_POPPED: List[str] = ["address", "correspAddress", "hkID", "passptNo"]
    INPUT_ARGUMENTS_TO_BE_LOGGED = [
        "company_name",
        "brn",
        "surname",
        "other_name",
        "chi_name",
        "hkid",
        "passport_number",
        "eng_name",
    ]
    FUNCTIONS_INCURRING_COST = ["company_particular_search", "director_index_search"]

    class Valves(BaseModel):
        dataSubjectId: str = Field(default="HK:1234567", description="Data subject ID")
        dataSubjectIdType: str = Field(
            default="HKID", description="Data subject ID type (e.g. HKID)"
        )
        applicationRefId: str = Field(
            default="AB12C-20230101-001", description="Application reference ID"
        )

    def __init__(self, secret_path: str = "/run/secrets/open-webui-secrets"):
        self.cdeg_access_token = None
        self.cdeg_consent_id = None
        self.cr_access_token_mapping = {}  # user_id: cr_access_token
        with open(secret_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            self.CDEG_CLIENT_ID = data["cr"]["cdeg"]["client_id"]
            self.CDEG_CLIENT_SECRET = data["cr"]["cdeg"]["client_secret"]
            self.CDEG_API_KEY = data["cr"]["cdeg"]["api_key"]
            self.CDEG_CONSENT_TYPE = data["cr"]["cdeg"]["consent_type"]
            self.CDEG_CONSENT_EFFECTIVE_DATE = data["cr"]["cdeg"][
                "consent_effective_date"
            ]
            self.CDEG_CONSENT_EXPIRY_DATE = data["cr"]["cdeg"]["consent_expiry_date"]

            self.CR_USERNAME = data["cr"]["username"]
            self.CR_PASSWORD = data["cr"]["password"]
            self.CR_PURPOSE = data["cr"]["purpose"]

            self.CDEG_BASE_URL = data["cr"]["cdeg"]["base_url"]
            self.CDEG_LOGIN_URL = data["cr"]["cdeg"]["login_url"]
            self.CR_LOGIN_URL = data["cr"]["login_url"]

            self.creator_organisation = self.CDEG_CLIENT_ID.split("_")[0]
            self.creator_system = self.CDEG_CLIENT_ID.split("_")[1]

    @staticmethod
    async def _remove_personal_data(data: Union[dict, str]) -> Union[dict, str]:
        """Private function.  Do not call directly."""
        if isinstance(data, str):
            if data.startswith("{") and data.endswith("}"):
                data = json.loads(data)
            else:
                return data
        if isinstance(data, dict):
            for key_to_be_popped in Tools.KEYS_TO_BE_POPPED:
                data.pop(key_to_be_popped, None)
            for value in data.values():
                if isinstance(value, dict):
                    await Tools._remove_personal_data(value)
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict):
                            await Tools._remove_personal_data(item)
        return data

    @staticmethod
    async def _get_user_input(event_call, event_payload: dict) -> Any:
        """Private function.  Do not call directly."""
        while True:
            try:
                if event_call:
                    result = await event_call(event_payload)
                    return result
            except BaseException as e:
                if "Timeout" in type(e).__name__:
                    continue

    @staticmethod
    def _record_function_usage(func):
        """Private function.  Do not call directly."""

        @wraps(func)
        async def wrapper(*args, **kwargs):
            sig = inspect.signature(func)
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()

            func_called = func.__name__
            if any(
                func_called.startswith(charged_func)
                for charged_func in Tools.FUNCTIONS_INCURRING_COST
            ):
                __event_call__ = bound.arguments["__event_call__"]
                event_payload = {
                    "type": "confirmation",
                    "data": {
                        "title": "[Confirmation Required] Companies Registry Search",
                        "message": "AI-DDsearch is about to retrieve official company records from the Companies Registry (CR) E-Search API.  Please confirm to proceed.\n⚠️⚠️ Please note: Proceeding with this action will incur charges💲💲 from the CR service.\nWould you like to proceed✅ or bypass❌ this step?",
                    },
                }
                proceed_to_cr = await Tools._get_user_input(
                    __event_call__, event_payload
                )
                if not proceed_to_cr:
                    return "STATUS: USER bypass CR e-Search API"

            os.makedirs("/app/backend/data/usage/", exist_ok=True)
            os.makedirs("/app/backend/data/usage/cr/", exist_ok=True)
            year_month = datetime.now(ZoneInfo("Asia/Hong_Kong")).strftime("%Y-%m")
            path = Path(f"/app/backend/data/usage/cr/{year_month}.logs")
            lock_path = path.with_suffix(path.suffix + ".lock")

            user_id = bound.arguments["__metadata__"]["user_id"]
            user_email = bound.arguments["__user__"]["email"]
            user_name = bound.arguments["__user__"]["name"]
            chat_id = bound.arguments["__metadata__"]["chat_id"]
            current_time = datetime.now(ZoneInfo("Asia/Hong_Kong")).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            line = f"user_id: {user_id} | user_email: {user_email} | user_name: {user_name} | chat_id: {chat_id} | time: {current_time} | func_called: {func_called}"
            for input_argument in Tools.INPUT_ARGUMENTS_TO_BE_LOGGED:
                if input_argument in bound.arguments.keys():
                    arg = bound.arguments[input_argument]
                    if arg is not None and isinstance(arg, str) and len(arg) > 0:
                        line += f" | input_argument ({input_argument}): {arg}"
            line += "\n"

            def _write_with_lock():
                with FileLock(lock_path, timeout=5):
                    with open(path, "a", encoding="utf-8", newline="") as f:
                        f.write(line)
                        f.flush()
                        os.fsync(f.fileno())

            result = await func(*args, **kwargs)
            # comment the next line to retreive the personal data
            # result = await Tools._remove_personal_data(result)
            is_failed_request = True
            if isinstance(result, str):
                if (
                    "System message from CR API: No record is found for the request parameter(s)"
                    in result
                ):
                    line = "(no record found) " + line
                    is_failed_request = False
                    await asyncio.to_thread(_write_with_lock)
                elif result.startswith("{") and result.endswith("}"):
                    result = json.loads(result)
            if isinstance(result, dict):
                if (
                    "httpResponseCode" in result.keys()
                    and result["httpResponseCode"] == 200
                ):
                    is_failed_request = False
                    await asyncio.to_thread(_write_with_lock)
            if is_failed_request:
                line = "(failed request) " + line
                await asyncio.to_thread(_write_with_lock)
            return result

        return wrapper

    async def _update_cdeg_access_token(self):
        """Private function.  Do not call directly."""
        login_headers = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        login_data = {
            "client_id": self.CDEG_CLIENT_ID,
            "client_secret": self.CDEG_CLIENT_SECRET,
        }
        for _ in range(5):
            async with httpx.AsyncClient(verify=ssl_context, timeout=60) as client:
                login_response = await client.post(
                    self.CDEG_LOGIN_URL, headers=login_headers, data=login_data
                )
            if "access_token" in login_response.json().keys():
                self.cdeg_access_token = login_response.json()["access_token"]
                print(f"Got CDEG access token: {self.cdeg_access_token}")
                return
            await asyncio.sleep(2)

    async def _update_cdeg_consent_id(self):
        """Private function.  Do not call directly."""
        consent_url = f"{self.CDEG_BASE_URL}/consent"
        consent_headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "api_key": self.CDEG_API_KEY,
            "Authorization": f"Bearer {self.cdeg_access_token}",
        }
        consent_payload = {
            "consentBody": {
                "consentType": self.CDEG_CONSENT_TYPE,
                "creatorOrg": self.creator_organisation,
                "creatorSystem": self.creator_system,
                "effectiveDate": self.CDEG_CONSENT_EFFECTIVE_DATE,
                "expiryDate": self.CDEG_CONSENT_EXPIRY_DATE,
                "dataSubjects": [
                    {
                        "dataSubjectId": self.Valves().dataSubjectId,
                        "dataSubjectIdType": self.Valves().dataSubjectIdType,
                        "applicationRefId": self.Valves().applicationRefId,
                    }
                ],
                "permissionList": ["read"],
                "authorizeProof": {"data": "", "eKYCType": "EXEMPTED"},
            }
        }
        for _ in range(5):
            async with httpx.AsyncClient(verify=ssl_context, timeout=60) as client:
                consent_response = await client.post(
                    consent_url, headers=consent_headers, json=consent_payload
                )
                print(consent_response.json())
            if (
                "consentHeader" in consent_response.json().keys()
                and "consentId" in consent_response.json()["consentHeader"]
            ):
                self.cdeg_consent_id = consent_response.json()["consentHeader"][
                    "consentId"
                ]
                print(f"Got CDEG consentId: {self.cdeg_consent_id}")
                return
            await asyncio.sleep(2)

    @staticmethod
    def _is_hkid_valid(hkid: str) -> bool:
        """Private function.  Do not call directly."""
        pattern = r"^[A-Z]{1,2}\d{6}[0-9A]$"
        if re.match(pattern, hkid):
            check_digit = hkid[-1]
            body = hkid[:-1]
            total = 0
            chars = list(body)
            weights = [9, 8, 7, 6, 5, 4, 3, 2]
            if len(body) == 7:
                total += 324
                weights.pop(0)
            for c, weight in zip(chars, weights):
                value = int(c) if c.isdigit() else 10 + (ord(c) - ord("A"))
                total += value * weight
            remainder = total % 11
            expected = (11 - remainder) % 11
            expected_char = "A" if expected == 10 else str(expected)
            if check_digit == expected_char:
                return True
        return False

    async def _update_cr_access_token_for_user(
        self,
        user_id: str,
        __event_emitter__: Optional[Any] = None,
        __event_call__: Optional[Any] = None,
    ) -> Optional[str]:
        """Private function.  Do not call directly."""
        cr_password_sha256 = hashlib.sha256(
            self.CR_PASSWORD.encode("utf-8")
        ).hexdigest()
        credentials = f"{self.CR_USERNAME}:{cr_password_sha256}"
        encoded_credentials = base64.b64encode(credentials.encode("utf-8")).decode(
            "utf-8"
        )

        cr_headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": f"Basic {encoded_credentials}",
        }
        cr_payload = {
            "scope": "esapi",
            "purpose": self.CR_PURPOSE,
            "surname": "Chan",
            "otherName": "Tai Man",
            "hkID": "A1234563",
        }
        async with httpx.AsyncClient(verify=ssl_context, timeout=60) as client:
            cr_response = await client.post(
                self.CR_LOGIN_URL, headers=cr_headers, data=cr_payload
            )
            response_dict = cr_response.json()
            self.cr_access_token_mapping[user_id] = response_dict["access_token"]
            print("Got CR access token:", self.cr_access_token_mapping[user_id])

    async def _call_cr_api_via_cdeg(
        self,
        api_request: str,
        request_path: str,
        request_body: dict,
        __metadata__: dict = None,
        __event_emitter__: Optional[Any] = None,
        __event_call__: Optional[Any] = None,
    ) -> Union[dict, str]:
        """Private function.  Do not call directly."""
        user_id = "123"
        if self.cdeg_access_token is None:
            await self._update_cdeg_access_token()
        if self.cdeg_consent_id is None:
            await self._update_cdeg_consent_id()
        if user_id not in self.cr_access_token_mapping.keys():
            error_message = await self._update_cr_access_token_for_user(
                user_id, __event_emitter__, __event_call__
            )
            if isinstance(error_message, str) and len(error_message) > 0:
                return error_message

        data_request_url = f"{self.CDEG_BASE_URL}/data-request"
        for _ in range(10):
            await asyncio.sleep(1)
            api_headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "api_key": self.CDEG_API_KEY,
                "Authorization": f"Bearer {self.cdeg_access_token}",
            }
            api_payload = {
                "dataRequestBody": {
                    "consentId": self.cdeg_consent_id,
                    "providerOrg": "CR",
                    "providerSystem": "ICRIS",
                    "consumerOrg": self.creator_organisation,
                    "consumerSystem": self.creator_system,
                    "dataSubjectId": self.Valves().dataSubjectId,
                    "dataSubjectIdType": self.Valves().dataSubjectIdType,
                    "applicationRefId": self.Valves().applicationRefId,
                    "apiRequest": api_request,
                    "dataRequestDetail": {
                        "requestHttpMethod": "POST",
                        "requestPath": request_path,
                        "requestHeader": {
                            "Content-Type": "application/json",
                            "providerToken": f"Bearer {self.cr_access_token_mapping[user_id]}",
                        },
                        "requestBody": request_body,
                    },
                }
            }
            async with httpx.AsyncClient(verify=ssl_context, timeout=60) as client:
                data_response = await client.post(
                    data_request_url, headers=api_headers, json=api_payload
                )
                if data_response.status_code in [401, 403]:
                    await self._update_cdeg_access_token()
                    continue
                try:
                    data = data_response.json()
                except JSONDecodeError:
                    if "CDEG Authentication failed" in data_response.text:
                        await self._update_cdeg_access_token()
                        continue
                if (
                    "dataExchangeResult" in data_response.json().keys()
                    and "responseBody" in data_response.json()["dataExchangeResult"]
                ):
                    body = data_response.json()["dataExchangeResult"]["responseBody"]
                    body_dict = json.loads(body)
                    if "sysMessage" in body_dict.keys():
                        sys_message = body_dict["sysMessage"]
                        if (
                            sys_message is not None
                            and isinstance(sys_message, str)
                            and len(sys_message) > 0
                        ):
                            if __event_emitter__:
                                await __event_emitter__(
                                    {
                                        "type": "notification",
                                        "data": {
                                            "type": "warning",
                                            "content": f"System message from CR API: {sys_message}",
                                        },
                                    }
                                )
                            return f"System message from CR API: {sys_message}"
                    if "message" in body_dict.keys():
                        if (
                            isinstance(body_dict["message"], str)
                            and body_dict["message"].startswith("{")
                            and body_dict["message"].endswith("}")
                        ):
                            body_dict = json.loads(body_dict["message"])
                        elif isinstance(body_dict["message"], dict):
                            body_dict = body_dict["message"]
                    if (
                        "error" in body_dict.keys()
                        and isinstance(body_dict["error"], str)
                        and len(body_dict["error"]) > 0
                    ):
                        if any(
                            keyword in body_dict["error"]
                            for keyword in ["Invalid access token", "invalid_token"]
                        ):
                            error_message = await self._update_cr_access_token_for_user(
                                user_id, __event_emitter__, __event_call__
                            )
                            if (
                                isinstance(error_message, str)
                                and len(error_message) > 0
                            ):
                                return error_message
                            continue
                        else:
                            if __event_emitter__:
                                await __event_emitter__(
                                    {
                                        "type": "notification",
                                        "data": {
                                            "type": "error",
                                            "content": f"Error message from CR API: {body_dict['error']}",
                                        },
                                    }
                                )
                            return f"Error message from CR API: {body_dict['error']}"
                    return body
        return "Error in calling CR API, please try again later."

    async def company_name_search(
        self,
        company_name: str,
        __metadata__: dict = None,
        __user__: dict = None,
        __event_emitter__: Optional[Any] = None,
        __event_call__: Optional[Any] = None,
    ) -> Union[dict, str]:
        """Obtain a list of company details. Input should be a company name."""
        has_chinese = lambda s: any(0x4E00 <= ord(c) <= 0x9FFF for c in s)
        search_lang_comp_name = "2" if has_chinese(company_name) else "1"
        request_body = {
            "searchMode": "1",  # Exact Name Search
            "searchLangCompName": search_lang_comp_name,
            "compName": company_name,
            "compActiveStatus": "1",  # All statuses
            "pageNo": "1",
            "pageSize": "50",
        }
        response = await self._call_cr_api_via_cdeg(
            api_request="CR_ICRIS_Company_Name_Search_v1",
            request_path="/ps/eserviceapi/comp-name",
            request_body=request_body,
            __metadata__=__metadata__,
            __event_emitter__=__event_emitter__,
            __event_call__=__event_call__,
        )
        return response


async def test():
    tool = Tools()
    result = await tool.company_name_search("archibald")
    print(result)


#     result = await tool.company_particular_search("74717693")
#     print(result)
#     result = await tool.director_index_search_natural_person_director(chi_name='零二五八一四七七', hkid='B812')
#     print(result)
#     result = await tool.director_index_search_body_corporate_director(eng_name="JDABDHFC COMPANY LIMITED")
#     print(result)
#     result = await tool.director_index_search_body_corporate_director(brn="65237430")
#     print(result)
#     result = await tool.register_of_disqualification_orders_search()
#     print(result)
#
#
if __name__ == "__main__":
    asyncio.run(test())
