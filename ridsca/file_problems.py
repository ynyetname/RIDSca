"""What the user is told about each file problem: a label, then what happened, what it means
and what to do. Fixed text only: never add a file name or anything read from the file.

Only "disguised" is a warning sign (service.disguised_finding). The others can happen to
harmless files, so they never change the risk score."""

FILE_PROBLEMS = {
    "disguised": (
        "Program disguised as another file",
        "The name ends in {ext}, but this is really {program}. Scammers do this so that people open harmful "
        "software by mistake. Do not open it on your phone or computer. RIDSca did not open or run it.",
    ),
    "zip_bomb": (
        "File would unpack to an unsafe size",
        "This file is small but would unpack to a huge amount of data, which can freeze a device (a possible "
        "zip bomb). RIDSca did not unpack it. Do not open it unless the sender confirms it is genuine.",
    ),
    "unsafe_paths": (
        "File has unsafe contents inside",
        "This file contains unsafe file paths, which can put files in the wrong place on a device. RIDSca did "
        "not unpack it. Do not open it unless the sender confirms it is genuine.",
    ),
    "locked": (
        "File is locked with a password",
        "RIDSca could not see what is inside, so this file was not checked. Senders sometimes lock files for "
        "privacy, but scammers also do it to avoid checks. If you trust the sender, save a copy without the "
        "password and upload that.",
    ),
    "old_office": (
        "Old Word or PowerPoint format",
        "This file is saved in an old Office format that RIDSca cannot read, so it was not checked. If you "
        "trust the sender, save it again as {ext} and upload that copy.",
    ),
    "mismatch": (
        "File content does not match its name",
        "The name ends in {ext}, but the content is not a valid {expected} file, so it was not checked. A "
        "damaged or incomplete download can cause this. Download it again, or ask for a new copy.",
    ),
    "media": (
        "Audio and video cannot be checked",
        "RIDSca checks text only, so this file type is not supported. If someone asks for money, an OTP or an "
        "app install in it, type what they said into the message box.",
    ),
    "program": (
        "Program files cannot be checked",
        "This is a program or script, and this file type is not supported. RIDSca never runs programs. Do not "
        "open it if it came in a message you did not expect.",
    ),
    "unsupported": (
        "This type of file cannot be checked",
        "This file type is not supported, so it was not checked. Use text, PDF, DOCX, PPTX, PNG, JPEG, WEBP or "
        "APK. You can also upload a screenshot of it.",
    ),
    "too_large": (
        "File is too large",
        "This file is larger than the 20 MB limit, so it was not checked. Upload a smaller copy, or only the "
        "pages that worry you.",
    ),
    "image_too_large": (
        "Image is too large",
        "This image is larger than the 16-megapixel limit, so it was not checked. Crop it to the part with the "
        "message, or upload a normal screenshot.",
    ),
    "empty": (
        "File is empty",
        "There is nothing inside this file, so there was nothing to check. It may not have downloaded "
        "properly. Download it again and upload the new copy.",
    ),
    "timeout": (
        "File took too long to read",
        "Reading was stopped after {seconds} seconds, so this file was not checked. Very long or complex files "
        "can cause this. Upload a shorter copy, or only the pages that worry you.",
    ),
    "reader_stopped": (
        "File reading stopped unexpectedly",
        "RIDSca's file reader crashed or reached its limit, so this file was not checked. This does not mean "
        "the file is harmful, or that it is safe. Try a simpler copy or a screenshot.",
    ),
    "unreadable": (
        "File is damaged or cannot be read",
        "RIDSca could not read this file, so it was not checked. It may be damaged or saved in an unusual way. "
        "Download it again, or upload a screenshot.",
    ),
    "no_text": (
        "No readable text found",
        "This file opened, but RIDSca found no words in it to check. It may be blank, blurry or only a "
        "picture, or text reading may be unavailable. Upload a clearer copy, or type the words into the "
        "message box.",
    ),
    "duplicate": (
        "Same file added twice",
        "This file is identical to an earlier attachment, so RIDSca looked at it only once. See the result for the "
        "first copy.",
    ),
}
FILE_LABELS = {label for label, _ in FILE_PROBLEMS.values()}


def explain(kind, **values):
    """(label, message) for a file problem."""
    label, message = FILE_PROBLEMS[kind]
    return label, message.format(**values)
