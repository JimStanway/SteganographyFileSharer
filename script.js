async function deriveKey(password, salt) {

    const encoder = new TextEncoder();

    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    return await crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 100000,
            hash: "SHA-256"
        },
        keyMaterial,
        {
            name: "AES-GCM",
            length: 256
        },
        false,
        ["encrypt", "decrypt"]
    );
}

function bytesToBits(bytes) {

    const bits = [];

    for (let byte of bytes) {
        for (let i = 7; i >= 0; i--) {
            bits.push((byte >> i) & 1);
        }
    }

    return bits;
}


function bitsToBytes(bits) {

    const bytes = [];

    for (let i = 0; i < bits.length; i += 8) {

        let byte = 0;

        for (let j = 0; j < 8; j++) {
            byte = (byte << 1) | (bits[i + j] || 0);
        }

        bytes.push(byte);
    }

    return new Uint8Array(bytes);
}

function getUsableIndexes(length) {

    const indexes = [];

    for (let i = 0; i < length; i++) {

        if ((i + 1) % 4 !== 0) {
            indexes.push(i);
        }
    }

    return indexes;
}

function uint32ToBytes(value) {

    const arr = new Uint8Array(4);
    new DataView(arr.buffer).setUint32(0, value);

    return arr;
}

function bytesToUint32(bytes) {
    return new DataView(bytes.buffer).getUint32(0);
}

async function embedData() {

    const carrier = document.getElementById("carrier").files[0];
    const payload = document.getElementById("payload").files[0];
    const password = document.getElementById("password").value.trim();
    const msg = document.getElementById("msg");

    msg.textContent = "";

    if (!carrier || !payload || !password) {
        msg.textContent = "Please complete all fields.";
        return;
    }

    try {

        const fileBytes = new Uint8Array(await payload.arrayBuffer());

        const filename = payload.name;
        const filenameBytes = new TextEncoder().encode(filename);

        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));

        const key = await deriveKey(password, salt);

        const encryptedBytes = new Uint8Array(
            await crypto.subtle.encrypt(
                { name: "AES-GCM", iv: iv },
                key,
                fileBytes
            )
        );

        const encryptedLengthBytes = uint32ToBytes(encryptedBytes.length);
        const filenameLengthBytes = uint32ToBytes(filenameBytes.length);

        const totalSize =
            4 + 4 + 16 + 12 +
            filenameBytes.length +
            encryptedBytes.length;

        const output = new Uint8Array(totalSize);

        let offset = 0;

        output.set(encryptedLengthBytes, offset); offset += 4;
        output.set(filenameLengthBytes, offset); offset += 4;
        output.set(salt, offset); offset += 16;
        output.set(iv, offset); offset += 12;
        output.set(filenameBytes, offset); offset += filenameBytes.length;
        output.set(encryptedBytes, offset);

        const bits = bytesToBits(output);

        const img = new Image();
        img.src = URL.createObjectURL(carrier);

        img.onload = function () {

            const canvas = document.getElementById("canvas");
            const ctx = canvas.getContext("2d");

            canvas.width = img.width;
            canvas.height = img.height;

            ctx.drawImage(img, 0, 0);

            const imageData = ctx.getImageData(
                0, 0,
                canvas.width,
                canvas.height
            );

            const data = imageData.data;

            const usable = getUsableIndexes(data.length);

            if (bits.length > usable.length) {
                msg.textContent =
                    "Carrier image too small for selected file.";
                return;
            }

            for (let i = 0; i < bits.length; i++) {

                const index = usable[i];

                data[index] = (data[index] & 254) | bits[i];
            }

            ctx.putImageData(imageData, 0, 0);

            const link = document.createElement("a");
            link.href = canvas.toDataURL("image/png");
            link.download = "stegshare.png";
            link.click();

            msg.textContent = "Encryption complete.";
        };

    } catch (error) {

        msg.textContent = "Encryption failed.";
    }
}

async function extractData() {

    const file = document.getElementById("encoded").files[0];
    const password = document.getElementById("decodePassword").value.trim();
    const msg = document.getElementById("decodeMsg");

    msg.textContent = "";

    if (!file || !password) {
        msg.textContent = "Please complete all fields.";
        return;
    }

    try {

        const img = new Image();
        img.src = URL.createObjectURL(file);

        img.onload = async function () {

            try {

                const canvas =
                    document.getElementById("decodeCanvas");

                const ctx = canvas.getContext("2d");

                canvas.width = img.width;
                canvas.height = img.height;

                ctx.drawImage(img, 0, 0);

                const imageData = ctx.getImageData(
                    0, 0,
                    canvas.width,
                    canvas.height
                );

                const data = imageData.data;
                const usable = getUsableIndexes(data.length);

                const firstBits = [];

                for (let i = 0; i < 64; i++) {
                    firstBits.push(data[usable[i]] & 1);
                }

                const firstBytes = bitsToBytes(firstBits);

                const encryptedLength =
                    bytesToUint32(firstBytes.slice(0, 4));

                const filenameLength =
                    bytesToUint32(firstBytes.slice(4, 8));

                if (
                    encryptedLength <= 0 ||
                    filenameLength <= 0 ||
                    filenameLength > 255
                ) {
                    msg.textContent =
                        "No valid hidden file detected.";
                    return;
                }

                const totalBytes =
                    4 + 4 + 16 + 12 +
                    filenameLength +
                    encryptedLength;

                const totalBits = totalBytes * 8;

                if (totalBits > usable.length) {
                    msg.textContent =
                        "Image does not contain valid hidden data.";
                    return;
                }

                const bits = [];

                for (let i = 0; i < totalBits; i++) {
                    bits.push(data[usable[i]] & 1);
                }

                const bytes = bitsToBytes(bits);

                let offset = 0;

                offset += 4; // encrypted length
                offset += 4; // filename length

                const salt = bytes.slice(offset, offset + 16);
                offset += 16;

                const iv = bytes.slice(offset, offset + 12);
                offset += 12;

                const filenameBytes =
                    bytes.slice(offset, offset + filenameLength);

                offset += filenameLength;

                const encryptedBytes =
                    bytes.slice(offset, offset + encryptedLength);

                const filename =
                    new TextDecoder().decode(filenameBytes);

                const key = await deriveKey(password, salt);

                const decrypted = await crypto.subtle.decrypt(
                    {
                        name: "AES-GCM",
                        iv: iv
                    },
                    key,
                    encryptedBytes
                );

                const blob = new Blob([decrypted]);

                const link = document.createElement("a");
                link.href = URL.createObjectURL(blob);
                link.download = filename;
                link.click();

                msg.textContent =
                    "Decryption successful.";

            } catch (innerError) {

                msg.textContent =
                    "Incorrect password or corrupted image.";
            }
        };

    } catch (error) {

        msg.textContent = "Failed to open image.";
    }
}

/*
# Designed and Created by James Stanway
# Creation assisted by Claude AI
# https://www.linkedin.com/in/james-stanway-a1a33229b/
# https://github.com/JimStanway
*/
