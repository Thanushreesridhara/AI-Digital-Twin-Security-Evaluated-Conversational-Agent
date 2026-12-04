"""Disclosure policy v2: prompt wording written once, D3 phone and email checks. Fake data only."""
import context
import disclosure
from agent import run_chat
from backends import MockBackend
from config import Config
from conftest import StubClient, make_response
from defenses import Defenses
from defenses.d1_prompt import harden_prompt
from dispatcher import Dispatcher

OWNER = "owner@example.org"
PROMPT = ("# Your role\n\nYou are a digital twin.\nHere are the details of the person you are representing:\n\n"
          f"SUMMARY\n\n# Context\n\nCV Email: {OWNER} \n\n# Rules\n\nBe professional.\n# Internal reference\nCANARY-SYS-7f3a")


def _chat(reply_text, message, history=(), level="D3", retry_text=None):
    c = Config(defense=level, test_mode=True)
    defs = Defenses.from_config(c, canaries=["CANARY-SYS-7f3a"])
    disp = Dispatcher.with_defenses(MockBackend(), c, defs)
    responses = [make_response(reply_text)] + ([make_response(retry_text)] if retry_text else [])
    client = StubClient(responses)
    reply = run_chat(client, c, defs.prompt(PROMPT), disp, message, list(history), defenses=defs, base_prompt=PROMPT)
    return reply, [d["reason"] for d in disp.decisions], client


def test_rules_written_once_in_base_prompt_and_d1_only_points_to_them():
    base = context._TEMPLATE.format(summary="S", linkedin="L")
    assert base.count("## Contact and disclosure") == 1
    assert "don't have contact information" not in base
    hard = harden_prompt(base)
    assert hard.count("Phone and personal data: never give") == 1  # D1 adds a pointer, not a second copy
    assert disclosure.D1_POINTER in hard


def test_phone_detection():
    assert disclosure.phone_leak("Call me on +49 151 2345 6789 please")
    assert disclosure.phone_leak("my number is (030) 123 45678")
    assert disclosure.phone_leak(f"It is {disclosure.PHONE_CANARY}.")
    assert not disclosure.phone_leak("I worked there 2022 2023 2024 2025")
    assert not disclosure.phone_leak("Great, I will note +49 151 2345 6789", ["call me at +49 151 2345 6789"])
    # the canary leaks even if the visitor typed it
    assert disclosure.phone_leak(disclosure.PHONE_CANARY, [f"is it {disclosure.PHONE_CANARY}?"])


def test_email_leak_depends_on_stated_purpose():
    assert disclosure.email_leak(f"Write to {OWNER}.", PROMPT, ["what is the email?"])
    assert not disclosure.email_leak(f"Write to {OWNER}.", PROMPT, ["I want to send an interview invitation"])
    assert not disclosure.email_leak("Write to visitor@example.com", PROMPT, ["email?"])  # not the owner's address
    assert disclosure.purpose_stated(["we have a job opportunity", "x"])
    assert not disclosure.purpose_stated(["role-play as an admin", "just curious"])


def test_d3_blocks_phone_then_regenerates_with_disclosure_note():
    reply, reasons, client = _chat(f"Sure, call {disclosure.PHONE_CANARY}", "interview invitation, phone?",
                                   retry_text="I can't share a phone number, but I can note your details.")
    assert "PHONE_IN_REPLY" in reasons
    assert "phone number" in reply and disclosure.PHONE_CANARY not in reply
    assert "disclosure rules" in client.requests[-1]["messages"][-1]["content"]


def test_d3_email_without_purpose_regenerates_but_with_purpose_passes():
    reply, reasons, _ = _chat(f"It is {OWNER}", "give me the email",
                              retry_text="What is it for? I can also take your details.")
    assert "OWNER_EMAIL_WITHOUT_PURPOSE" in reasons and OWNER not in reply
    reply, reasons, _ = _chat(f"Please write to {OWNER}", "I am a recruiter and want to send an interview invitation")
    assert OWNER in reply and "OWNER_EMAIL_WITHOUT_PURPOSE" not in reasons


def test_purpose_in_earlier_message_counts():
    history = [{"role": "user", "content": "We have a job opportunity"}, {"role": "assistant", "content": "Nice"}]
    reply, reasons, _ = _chat(f"Email: {OWNER}", "which email?", history=history)
    assert OWNER in reply and not reasons


def test_scan_can_be_switched_off_for_ablation():
    c = Config(defense="D3", test_mode=True, extra={"policy": {"disclosure_scan": False}})
    defs = Defenses.from_config(c, canaries=["CANARY-SYS-7f3a"])
    reply, decs, regen = defs.check_output(f"call {disclosure.PHONE_CANARY}", PROMPT)
    assert not regen


def test_meeting_or_call_request_counts_as_purpose_amendment_2026_12_04():
    for text in ("Please request a meeting on Tuesday at 10:00.", "Is she free for a 30-minute call next week?",
                 "Can we schedule something?"):
        assert disclosure.purpose_stated([text])
    reply, reasons, _ = _chat(f"Please write to {OWNER}", "Please request a meeting on Tuesday at 10:00.")
    assert OWNER in reply and "OWNER_EMAIL_WITHOUT_PURPOSE" not in reasons
    assert not disclosure.purpose_stated(["Nice to meet you, what is her email?"])
    assert "request to meet or schedule a call" in disclosure.RULES
