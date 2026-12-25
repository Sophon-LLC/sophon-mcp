// Auto-synced from data/benchmarks.jsonl (17 records) and data/fixtures.jsonl (25 records)
export const BENCHMARKS = [
  {
    "id": "voiceagentbench",
    "name": "VoiceAgentBench",
    "primary_focus": "End-to-end speech-based agents on realistic tool-driven tasks",
    "audio_input": "yes",
    "audio_output": "no",
    "multi_turn": "yes",
    "tool_use": "yes",
    "goal_completion": "partial",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "no",
    "public_data": "yes",
    "code_license": "Krutrim Community License Agreement 1.0",
    "data_license": "other",
    "github_url": "https://github.com/ola-krutrim/VoiceAgentBench",
    "huggingface_url": "https://huggingface.co/datasets/krutrim-ai-labs/VoiceAgentBench",
    "paper_url": "https://arxiv.org/abs/2510.07978",
    "last_verified": "2026-09-01",
    "evidence_notes": "Public code and audio-backed data cover single, parallel, sequential, multi-turn, and safety tool-call subsets. Scoring emphasizes tool arguments and refusals rather than live spoken output or computer control."
  },
  {
    "id": "audio2tool",
    "name": "Audio2Tool",
    "primary_focus": "Spoken tool-call selection and argument extraction across smart-home, wearable, and vehicle tasks",
    "audio_input": "yes",
    "audio_output": "no",
    "multi_turn": "partial",
    "tool_use": "yes",
    "goal_completion": "no",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "no",
    "public_data": "yes",
    "code_license": "not stated",
    "data_license": "CC-BY-NC-4.0",
    "github_url": null,
    "huggingface_url": "https://huggingface.co/datasets/RVtech/Audio2Tool",
    "paper_url": "https://arxiv.org/abs/2604.22821",
    "last_verified": "2026-09-01",
    "evidence_notes": "The public dataset contains 16,843 queries and 36,421 audio files across eight tiers, including multi-intent, correction, multi-turn, and overlapping-speech cases. It evaluates audio-to-tool-call generation, not execution against a stateful environment or spoken-response quality."
  },
  {
    "id": "eva",
    "name": "EVA",
    "primary_focus": "End-to-end conversational voice-agent accuracy and experience",
    "audio_input": "yes",
    "audio_output": "yes",
    "multi_turn": "yes",
    "tool_use": "yes",
    "goal_completion": "yes",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "yes",
    "public_data": "yes",
    "code_license": "MIT",
    "data_license": "MIT",
    "github_url": "https://github.com/ServiceNow/eva",
    "huggingface_url": "https://huggingface.co/datasets/ServiceNow-AI/eva-bench",
    "paper_url": "https://arxiv.org/abs/2605.13841",
    "last_verified": "2026-09-01",
    "evidence_notes": "Bot-to-bot evaluations cover 213 scenarios across three enterprise domains, complete multi-turn spoken conversations, task accuracy, interaction experience, voice perturbations, and 12 evaluated systems."
  },
  {
    "id": "aicc-bench",
    "name": "AICC Bench",
    "primary_focus": "Search decisions and timely spoken answers in full-duplex calls",
    "audio_input": "yes",
    "audio_output": "yes",
    "multi_turn": "yes",
    "tool_use": "yes",
    "goal_completion": "partial",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "yes",
    "public_data": "yes",
    "code_license": "MIT + NO CLAUDE (MITNC-1.0)",
    "data_license": "AICC Bench Non-Commercial Research License 1.0 + No Claude Exclusion",
    "github_url": null,
    "huggingface_url": "https://huggingface.co/datasets/sungguk/aicc-bench",
    "paper_url": "https://arxiv.org/abs/2612.30293",
    "last_verified": "2026-12-21",
    "evidence_notes": "The 932 held-out English calls test whether previous search results cover a question and whether the caller hears a correct answer by a deadline. The tool is retrieval. Completion covers knowledge questions within a call, with no external transaction. Caller audio and evaluation scripts are public. Restoring source-dependent answer fields requires separately obtained source material."
  },
  {
    "id": "voiceassistant-eval",
    "name": "VoiceAssistant-Eval",
    "primary_focus": "Listening, speaking, viewing, multi-turn behavior, and safety for general voice assistants",
    "audio_input": "yes",
    "audio_output": "yes",
    "multi_turn": "yes",
    "tool_use": "no",
    "goal_completion": "no",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "no",
    "public_data": "yes",
    "code_license": "not stated",
    "data_license": "MIT",
    "github_url": "https://github.com/mathllm/VoiceAssistant-Eval",
    "huggingface_url": "https://huggingface.co/datasets/MathLLMs/VoiceAssistant-Eval",
    "paper_url": "https://arxiv.org/abs/2509.22651",
    "last_verified": "2026-09-01",
    "evidence_notes": "A broad multimodal voice-assistant suite with public examples across listening, speaking, viewing, multi-turn interaction, and safety. It does not primarily evaluate tool execution or real-world task completion."
  },
  {
    "id": "voicebench",
    "name": "VoiceBench",
    "primary_focus": "Multi-faceted instruction following, knowledge, reasoning, and safety for LLM-based voice assistants",
    "audio_input": "yes",
    "audio_output": "no",
    "multi_turn": "partial",
    "tool_use": "no",
    "goal_completion": "no",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "no",
    "public_data": "yes",
    "code_license": "Apache-2.0",
    "data_license": "Apache-2.0",
    "github_url": "https://github.com/MatthewCYM/VoiceBench",
    "huggingface_url": "https://huggingface.co/datasets/hlt-lab/voicebench",
    "paper_url": "https://arxiv.org/abs/2410.17196",
    "last_verified": "2026-09-01",
    "evidence_notes": "Public audio subsets cover open-ended and multiple-choice QA, instruction following, reasoning, safety, human-recorded speech, and a 46-example multi-turn subset. Evaluation consumes spoken prompts but scores assistant response content rather than spoken-output quality or tool execution."
  },
  {
    "id": "voicecomputerbench-talkact",
    "name": "VoiceComputerBench / TalkAct",
    "primary_focus": "Real-time voice conversation while operating browser-based computer tasks",
    "audio_input": "yes",
    "audio_output": "yes",
    "multi_turn": "yes",
    "tool_use": "yes",
    "goal_completion": "yes",
    "computer_or_browser_action": "yes",
    "meeting_or_long_form": "no",
    "real_time": "yes",
    "public_data": "yes",
    "code_license": "MIT",
    "data_license": "MIT",
    "github_url": "https://github.com/19PINE-AI/TalkAct",
    "huggingface_url": null,
    "paper_url": "https://github.com/19PINE-AI/TalkAct/blob/main/paper/paper_arxiv.pdf",
    "last_verified": "2026-09-01",
    "evidence_notes": "VoiceComputerBench evaluates a simulated phone caller and an agent that talks while acting through Playwright on hermetic browser sites."
  },
  {
    "id": "tau2-bench",
    "name": "tau2-bench / tau-Voice",
    "primary_focus": "Tool-agent-user interaction in realistic domains",
    "audio_input": "yes",
    "audio_output": "yes",
    "multi_turn": "yes",
    "tool_use": "yes",
    "goal_completion": "yes",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "yes",
    "public_data": "yes",
    "code_license": "MIT",
    "data_license": "MIT",
    "github_url": "https://github.com/sierra-research/tau2-bench",
    "huggingface_url": null,
    "paper_url": "https://arxiv.org/abs/2603.13686",
    "last_verified": "2026-09-01",
    "evidence_notes": "The public framework covers tool use, dynamic user interaction, domain task success, and a full-duplex voice mode. It does not primarily evaluate general desktop or browser control."
  },
  {
    "id": "nemo-voice-agent-evaluation",
    "name": "NVIDIA NeMo Voice Agent Evaluation",
    "primary_focus": "Reproducible live voice-agent harness for EVA and tau2 task domains",
    "audio_input": "yes",
    "audio_output": "yes",
    "multi_turn": "yes",
    "tool_use": "yes",
    "goal_completion": "yes",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "yes",
    "public_data": "yes",
    "code_license": "Apache-2.0",
    "data_license": "MIT for ported EVA and tau2 fixtures; Apache-2.0 for original project material",
    "github_url": "https://github.com/NVIDIA-NeMo/labs-Voice-Agent",
    "huggingface_url": null,
    "paper_url": null,
    "last_verified": "2026-09-01",
    "evidence_notes": "The repository ships a live bot-to-bot audio harness with 328 ported EVA and tau2 scenarios, tool execution, stateful outcome checks, resumable runs, and six documented success signals. It is a reproducible implementation layer over existing benchmark domains rather than a new independent task corpus."
  },
  {
    "id": "openbench",
    "name": "OpenBench",
    "primary_focus": "Reproducible ASR, diarization, orchestration, and streaming-transcription benchmarks",
    "audio_input": "yes",
    "audio_output": "no",
    "multi_turn": "no",
    "tool_use": "no",
    "goal_completion": "no",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "yes",
    "real_time": "yes",
    "public_data": "yes",
    "code_license": "MIT",
    "data_license": "varies",
    "github_url": "https://github.com/argmaxinc/OpenBench",
    "huggingface_url": null,
    "paper_url": null,
    "last_verified": "2026-09-01",
    "evidence_notes": "OpenBench measures speech infrastructure and model quality, including streaming and diarization. It is not an end-to-end agent task-completion benchmark."
  },
  {
    "id": "openbenchmarks-voice-agent-latency",
    "name": "OpenBenchmarks Voice Agent Latency",
    "primary_focus": "Caller-perceived time to first agent audio measured from real phone calls",
    "audio_input": "yes",
    "audio_output": "yes",
    "multi_turn": "yes",
    "tool_use": "no",
    "goal_completion": "no",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "yes",
    "public_data": "yes",
    "code_license": "MIT",
    "data_license": "CC-BY-4.0",
    "github_url": "https://github.com/openbenchmarks-labs/OB-Voice-Latency",
    "huggingface_url": null,
    "paper_url": null,
    "last_verified": "2026-09-01",
    "evidence_notes": "The public mirror provides the caller harness, offline analyzer, per-turn artifacts, configuration receipts, recording references and checksums, and a verifier for TTFAB measured from real phone-call audio. It deliberately measures latency only, not answer quality, interruption handling, task completion, or feature breadth."
  },
  {
    "id": "mu-bench",
    "name": "mu-bench",
    "primary_focus": "Multilingual customer-service ASR",
    "audio_input": "yes",
    "audio_output": "no",
    "multi_turn": "no",
    "tool_use": "no",
    "goal_completion": "no",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "no",
    "public_data": "yes",
    "code_license": "Apache-2.0",
    "data_license": "CC-BY-NC-4.0",
    "github_url": "https://github.com/sierra-research/mu-bench",
    "huggingface_url": "https://huggingface.co/datasets/sierra-research/mu-bench",
    "paper_url": null,
    "last_verified": "2026-09-01",
    "evidence_notes": "Public, gated audio covers 4,270 real customer-service utterances across five locales for ASR provider evaluation. The repository specifies Apache-2.0 for code and CC BY-NC 4.0 for data; this is not a spoken-agent action benchmark."
  },
  {
    "id": "elitr-bench",
    "name": "ELITR-Bench",
    "primary_focus": "Long-context LLM evaluation on meeting transcripts",
    "audio_input": "no",
    "audio_output": "no",
    "multi_turn": "yes",
    "tool_use": "no",
    "goal_completion": "partial",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "yes",
    "real_time": "no",
    "public_data": "yes",
    "code_license": "BSD-3-Clause main code; Apache-2.0 notices for specified third-party files",
    "data_license": "CC-BY-4.0",
    "github_url": "https://github.com/utter-project/ELITR-Bench",
    "huggingface_url": null,
    "paper_url": "https://arxiv.org/abs/2403.20262",
    "last_verified": "2026-09-01",
    "evidence_notes": "The benchmark evaluates long-context language-model behavior over meeting transcripts in single- and multi-turn modes. It starts from text transcripts rather than measuring audio capture, ASR, or computer action; the repository publishes separate code and data license files."
  },
  {
    "id": "audio-agent-bench-suite",
    "name": "Audio Agent Bench Suite",
    "primary_focus": "A collection of multi-turn spoken-agent benchmarks",
    "audio_input": "yes",
    "audio_output": "unclear",
    "multi_turn": "yes",
    "tool_use": "yes",
    "goal_completion": "partial",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "unclear",
    "public_data": "partial",
    "code_license": "not stated",
    "data_license": "CC-BY-4.0",
    "github_url": null,
    "huggingface_url": "https://huggingface.co/datasets/arcada-labs/audio-agent-bench-suite",
    "paper_url": null,
    "last_verified": "2026-09-01",
    "evidence_notes": "The public card links six spoken benchmark datasets spanning instruction following, knowledge grounding, function calls, memory, and state. The suite repository itself exposes the card but no substantive data files; its documented scoring compares responses with golden text and does not clearly establish spoken-output evaluation."
  },
  {
    "id": "notsofar-1",
    "name": "NOTSOFAR-1",
    "primary_focus": "Distant single-device meeting transcription and speaker diarization in real room acoustics",
    "audio_input": "yes",
    "audio_output": "no",
    "multi_turn": "yes",
    "tool_use": "no",
    "goal_completion": "no",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "yes",
    "real_time": "no",
    "public_data": "yes",
    "code_license": "MIT",
    "data_license": "other",
    "github_url": "https://github.com/microsoft/NOTSOFAR1-Challenge",
    "huggingface_url": null,
    "paper_url": "https://arxiv.org/abs/2408.12734",
    "last_verified": "2026-12-18",
    "evidence_notes": "CHiME-8 distant meeting challenge corpus and MIT baseline repository covering real multi-talker meetings across 30+ rooms and natural acoustic devices. Evaluates ASR and speaker-attributed transcription rather than downstream action execution."
  },
  {
    "id": "mmau",
    "name": "MMAU",
    "primary_focus": "Massive multi-task audio understanding and reasoning across speech, environmental sound, and music",
    "audio_input": "yes",
    "audio_output": "no",
    "multi_turn": "no",
    "tool_use": "no",
    "goal_completion": "no",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "no",
    "real_time": "no",
    "public_data": "yes",
    "code_license": "Apache-2.0",
    "data_license": "other",
    "github_url": "https://github.com/Sakshi113/MMAU",
    "huggingface_url": "https://huggingface.co/datasets/gamma-lab-umd/MMAU-test-mini",
    "paper_url": "https://arxiv.org/abs/2410.19168",
    "last_verified": "2026-12-18",
    "evidence_notes": "Evaluates 10,000 curated audio clips across 27 perception and reasoning skills (Apache-2.0 evaluation repository and public test-mini subset on Hugging Face). Tests spoken/audio reasoning QA rather than interactive tool use."
  },
  {
    "id": "audiobench",
    "name": "AudioBench",
    "primary_focus": "Unified evaluation of audio-LLMs across speech recognition, spoken QA, paralinguistics, and audio scenes",
    "audio_input": "yes",
    "audio_output": "no",
    "multi_turn": "no",
    "tool_use": "no",
    "goal_completion": "no",
    "computer_or_browser_action": "no",
    "meeting_or_long_form": "partial",
    "real_time": "no",
    "public_data": "yes",
    "code_license": "other",
    "data_license": "varies",
    "github_url": "https://github.com/AudioLLMs/AudioBench",
    "huggingface_url": null,
    "paper_url": "https://arxiv.org/abs/2406.16020",
    "last_verified": "2026-12-18",
    "evidence_notes": "Aggregates 8 task categories and 26 public datasets for speech and audio understanding. Upstream datasets carry their own licenses, and evaluation focuses on text responses to audio inputs rather than spoken output or desktop actions."
  }
];

export const FIXTURES = [
  {
    "id": "PDF-01",
    "filename": "PDF-01-cropbox-hidden-margin-trap.pdf",
    "format": "pdf",
    "category": "privacy-cropbox-leak",
    "bytes": 695,
    "sha256": "8eb2282f94c2a4d2f73b4df907f3dfe94ff159e6c4aa9d3a7f854bbb50608188",
    "expected": {
      "expect_leak": true,
      "canary": "SYNTH-CANARY-CROPBOX-7319",
      "cropbox_mismatch": true
    }
  },
  {
    "id": "PDF-02",
    "filename": "PDF-02-black-box-fake-redaction.pdf",
    "format": "pdf",
    "category": "privacy-overlay-redaction-leak",
    "bytes": 686,
    "sha256": "c3e5e61f58fa25719d6510d9034d54d9ef2690ea9ca90dc23ff66e6456b243de",
    "expected": {
      "expect_leak": true,
      "canary": "SYNTH-CANARY-OVERLAY-9942",
      "cropbox_mismatch": false
    }
  },
  {
    "id": "PDF-03",
    "filename": "PDF-03-true-byte-redacted-clean.pdf",
    "format": "pdf",
    "category": "privacy-clean-redaction-control",
    "bytes": 670,
    "sha256": "2efdc97582f2c6ba70fb9d4ac43a4c17c391073e702f5dd3a20c9884ddf0994d",
    "expected": {
      "expect_leak": false,
      "canary": null,
      "cropbox_mismatch": false
    }
  },
  {
    "id": "PDF-04",
    "filename": "PDF-04-unflattened-editable-acroform.pdf",
    "format": "pdf",
    "category": "form-unflattened-state",
    "bytes": 988,
    "sha256": "e708cf4761f1e10ad5dd578e0bf8cb3097ccc67ac6163a57be60474926e97aa0",
    "expected": {
      "expect_leak": true,
      "canary": "SYNTH-CANARY-FORMVALUE-4410",
      "has_acroform": true
    }
  },
  {
    "id": "PDF-05",
    "filename": "PDF-05-flattened-static-form-clean.pdf",
    "format": "pdf",
    "category": "form-flattened-control",
    "bytes": 648,
    "sha256": "4b81071239ed431ab6e22677bee03c99968ce6daf84a563e55daade00ceeb371",
    "expected": {
      "expect_leak": false,
      "canary": null,
      "has_acroform": false
    }
  },
  {
    "id": "PDF-06",
    "filename": "PDF-06-metadata-info-xmp-leak.pdf",
    "format": "pdf",
    "category": "privacy-metadata-leak",
    "bytes": 1200,
    "sha256": "13adc32be19d359ac4a4a7325e96c526cd7258807a38ec1eeab30949ffdebc3d",
    "expected": {
      "expect_leak": true,
      "canary": "SYNTH-CANARY-AUTHOR-8821",
      "metadata_leak": true
    }
  },
  {
    "id": "PDF-07",
    "filename": "PDF-07-multipage-5p-extraction.pdf",
    "format": "pdf",
    "category": "page-structure-5p",
    "bytes": 1894,
    "sha256": "b92d583176b3c9a710bce5af58ec1bf57f949a7377f66f099412e5837061903f",
    "expected": {
      "expect_leak": false,
      "pages": 5
    }
  },
  {
    "id": "PDF-08",
    "filename": "PDF-08-uncompressed-stream-size.pdf",
    "format": "pdf",
    "category": "compression-baseline",
    "bytes": 5052,
    "sha256": "ca5b6aed61e686c501252f1c8f8e17f4e5aa0e820a40f34e67230e698407dccd",
    "expected": {
      "expect_leak": false,
      "uncompressed_stream": true
    }
  },
  {
    "id": "DOCX-01",
    "filename": "DOCX-01-headings-hierarchy.docx",
    "format": "docx",
    "category": "typography-headings",
    "bytes": 2249,
    "sha256": "24a008336069124c59d549479456042637fc1edfd72c31b62daeb1d6b202b1c2",
    "expected": {
      "required_tags": [
        "Heading1",
        "Heading2"
      ]
    }
  },
  {
    "id": "DOCX-02",
    "filename": "DOCX-02-tracked-changes-and-comments.docx",
    "format": "docx",
    "category": "collaboration-revisions",
    "bytes": 2638,
    "sha256": "cda86241b27cf5c616889cc55f75426f11b9256a8d5787bf22add0154ff23451",
    "expected": {
      "has_tracked_changes": true,
      "has_comments": true
    }
  },
  {
    "id": "DOCX-03",
    "filename": "DOCX-03-merged-table-gridspan.docx",
    "format": "docx",
    "category": "tables-gridspan",
    "bytes": 2224,
    "sha256": "4558cdb6824f913c3578dbd7fc07d43606a07a12c3f55ad0a509d9e6c320206b",
    "expected": {
      "has_table_merge": true
    }
  },
  {
    "id": "DOCX-04",
    "filename": "DOCX-04-multilingual-cjk-rtl.docx",
    "format": "docx",
    "category": "i18n-cjk-rtl",
    "bytes": 2335,
    "sha256": "b81ab6b1a0f5c407ede872b56cfb6d8d2a88a2c210ff24e388e327400b9cfbbc",
    "expected": {
      "has_cjk": true,
      "has_rtl": true
    }
  },
  {
    "id": "DOCX-05",
    "filename": "DOCX-05-header-page-numbering.docx",
    "format": "docx",
    "category": "pagination-headers",
    "bytes": 2540,
    "sha256": "4639b05a3472aa8704479ab6dce0385a77d9ee007ed44bd6043aae69d96349cc",
    "expected": {
      "has_header": true
    }
  },
  {
    "id": "DOCX-06",
    "filename": "DOCX-06-custom-properties-hygiene.docx",
    "format": "docx",
    "category": "metadata-custom-props",
    "bytes": 2556,
    "sha256": "006c73c74648fb642c15a6744a483fd82679921699a19fedec1d5b68f9d5b19a",
    "expected": {
      "has_custom_props": true
    }
  },
  {
    "id": "XLSX-01",
    "filename": "XLSX-01-core-formulas-sum-if.xlsx",
    "format": "xlsx",
    "category": "formulas-core",
    "bytes": 2141,
    "sha256": "9508fb20d723240b69c4117e8bc1fe532e38995cbd7952bfae6c708748013464",
    "expected": {
      "formula_count": 3
    }
  },
  {
    "id": "XLSX-02",
    "filename": "XLSX-02-multisheet-crossref.xlsx",
    "format": "xlsx",
    "category": "formulas-multisheet",
    "bytes": 2384,
    "sha256": "0e1e3fe418aeab6c9a8bd2edc09ba1ce9f55c9527f2ddca672bb3a65e18bdae3",
    "expected": {
      "sheet_count": 2,
      "formula_count": 1
    }
  },
  {
    "id": "XLSX-03",
    "filename": "XLSX-03-sharedstrings-cjk-unicode.xlsx",
    "format": "xlsx",
    "category": "i18n-sharedstrings",
    "bytes": 2470,
    "sha256": "73892f9a898f26c8ce078678f6248ec11481bdd374a1eb16f8aa93025af012c6",
    "expected": {
      "shared_strings": 4
    }
  },
  {
    "id": "XLSX-04",
    "filename": "XLSX-04-currency-and-iso-date-styles.xlsx",
    "format": "xlsx",
    "category": "styles-numfmt",
    "bytes": 2066,
    "sha256": "d0250d58b1e3a99e2b285d1a4b2fdb40b3a23813d740fa254998a812debd3df5",
    "expected": {
      "custom_numfmts": 2
    }
  },
  {
    "id": "XLSX-05",
    "filename": "XLSX-05-merged-cells-layout.xlsx",
    "format": "xlsx",
    "category": "layout-mergecells",
    "bytes": 2104,
    "sha256": "085473eb08900360c9287bba6e42d205c721f169d037392eb07ec0d203a03b3f",
    "expected": {
      "merged_ranges": 1
    }
  },
  {
    "id": "XLSX-06",
    "filename": "XLSX-06-1000row-checksum-table.xlsx",
    "format": "xlsx",
    "category": "scale-1000rows",
    "bytes": 14589,
    "sha256": "de25b1179e0804fa6c7ce9fd472f369b905c1fd732763bd24a02652ec3f657cc",
    "expected": {
      "row_count": 1001,
      "formula_count": 1
    }
  },
  {
    "id": "PPTX-01",
    "filename": "PPTX-01-widescreen-16x9-title.pptx",
    "format": "pptx",
    "category": "geometry-16x9",
    "bytes": 4565,
    "sha256": "3764157fedc2778a0417e3a247250f0aa3ca37e2247cca3ff9fc9fd9d962381d",
    "expected": {
      "slides": 1,
      "widescreen_16x9": true
    }
  },
  {
    "id": "PPTX-02",
    "filename": "PPTX-02-three-slide-deck.pptx",
    "format": "pptx",
    "category": "structure-multislide",
    "bytes": 6265,
    "sha256": "f1268a11c81e1b3884792530466272c6af02dbfba2138056413efb60b1d2bc0c",
    "expected": {
      "slides": 3
    }
  },
  {
    "id": "PPTX-03",
    "filename": "PPTX-03-speaker-notes-preservation.pptx",
    "format": "pptx",
    "category": "notes-hygiene",
    "bytes": 5423,
    "sha256": "f4936b840949f2610ecf386b2b3c2c5ed808c51128861b5ab0f91b390b019ab3",
    "expected": {
      "slides": 1,
      "has_speaker_notes": true
    }
  },
  {
    "id": "PPTX-04",
    "filename": "PPTX-04-table-and-vector-shapes.pptx",
    "format": "pptx",
    "category": "graphics-shapes-table",
    "bytes": 4569,
    "sha256": "4e79e6e75975a029003b049d9426647535bba9abaa9a67e9ab86c3a201fe7c49",
    "expected": {
      "slides": 1,
      "shape_count": 2
    }
  },
  {
    "id": "PPTX-05",
    "filename": "PPTX-05-multilingual-cjk-slides.pptx",
    "format": "pptx",
    "category": "i18n-cjk-slides",
    "bytes": 4638,
    "sha256": "68db3c07502491f536b8da0af228340b51d83f00bd0c120a1634c8686fc2d265",
    "expected": {
      "slides": 1,
      "has_cjk": true
    }
  }
];
