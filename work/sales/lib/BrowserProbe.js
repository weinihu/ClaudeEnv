(async function () {
    const started = performance.now();
    const emptyExit = () => ({ ip: null, country: null, issue: null, elapsedMs: 0 });

    async function readExit() {
        const result = emptyExit();
        const requestStarted = performance.now();
        try {
            const response = await fetch("https://cloudflare.com/cdn-cgi/trace", {
                cache: "no-store",
                credentials: "omit",
                mode: "cors"
            });
            const text = await response.text();
            const values = {};
            text.split(/\r?\n/).forEach(line => {
                const separator = line.indexOf("=");
                if (separator > 0) values[line.slice(0, separator)] = line.slice(separator + 1).trim();
            });
            result.ip = values.ip || null;
            result.country = values.loc || null;
            if (!response.ok) result.issue = "HTTP " + response.status;
            if (!result.ip) result.issue = result.issue || "测点未返回 IPv4";
        } catch (error) {
            result.issue = "浏览器出口检测失败";
        }
        result.elapsedMs = Math.round(performance.now() - requestStarted);
        return result;
    }

    async function measure(url) {
        const requestStarted = performance.now();
        try {
            await fetch(url, { cache: "no-store", credentials: "omit", mode: "no-cors" });
            return { ip: null, country: null, issue: null,
                elapsedMs: Math.round(performance.now() - requestStarted) };
        } catch (error) {
            return { ip: null, country: null, issue: "请求失败",
                elapsedMs: Math.round(performance.now() - requestStarted) };
        }
    }

    async function readIce() {
        const result = { complete: false, udp: 0, publicUdp: 0, total: 0 };
        if (typeof RTCPeerConnection !== "function") return result;
        const peer = new RTCPeerConnection(stun ? { iceServers: [{ urls: stun }] } : {});
        const candidates = [];
        const complete = new Promise(resolve => {
            const timer = setTimeout(resolve, 5000);
            peer.onicecandidate = event => {
                if (event.candidate) {
                    candidates.push(event.candidate.candidate || "");
                    return;
                }
                clearTimeout(timer);
                resolve();
            };
        });
        try {
            peer.createDataChannel("claudeenv");
            const offer = await peer.createOffer();
            await peer.setLocalDescription(offer);
            await complete;
        } catch (error) {
            return result;
        } finally {
            peer.close();
        }
        result.complete = true;
        result.total = candidates.length;
        result.udp = candidates.filter(value => /\sudp\s/i.test(value)).length;
        result.publicUdp = candidates.filter(value => /\sudp\s/i.test(value) &&
            /\btyp\s+(srflx|relay)\b/i.test(value)).length;
        return result;
    }

    const network = latencyOnly ? emptyExit() : await readExit();
    const rtc = await readIce();
    const latencies = fullLatency ? await Promise.all([
        measure("https://claude.ai/favicon.ico"),
        measure("https://api.anthropic.com/"),
        measure("https://platform.claude.com/")
    ]) : [];
    return {
        network,
        rtc,
        language: navigator.language || null,
        zone: Intl.DateTimeFormat().resolvedOptions().timeZone || null,
        intlLocale: Intl.DateTimeFormat().resolvedOptions().locale || null,
        renderedFont: null,
        latencies,
        elapsedMs: Math.round(performance.now() - started)
    };
})()
