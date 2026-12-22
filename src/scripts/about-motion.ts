let cleanupAboutMotion: (() => void) | undefined;

type Pose = { x: number; y: number; scale: number };

/**
 * The hero is laid out in its final, compact position and pinned with CSS
 * sticky. This script only moves the avatar and the copy from a large centered
 * pose to that position, in direct proportion to the scroll offset.
 */
export function initAboutMotion() {
	cleanupAboutMotion?.();
	cleanupAboutMotion = undefined;

	const hero = document.querySelector<HTMLElement>(".about-hero");
	const mainbox = hero?.querySelector<HTMLElement>(".about-mainbox");
	const avatar = hero?.querySelector<HTMLElement>(".about-avatar");
	const copy = hero?.querySelector<HTMLElement>(".about-copy");
	if (!hero || !mainbox || !avatar || !copy) return;

	const reveals = Array.from(
		document.querySelectorAll<HTMLElement>(".about-reveal"),
	);
	const media = window.matchMedia("(prefers-reduced-motion: reduce)");
	let avatarPose: Pose = { x: 0, y: 0, scale: 1 };
	let copyPose: Pose = { x: 0, y: 0, scale: 1 };
	let distance = 1;
	let contentBottom = (_amount: number) => 0;
	let frame = 0;

	const clamp = (value: number, min = 0, max = 1) =>
		Math.min(max, Math.max(min, value));
	const smooth = (value: number) => value * value * (3 - 2 * value);

	const place = (element: HTMLElement, pose: Pose, amount: number) => {
		element.style.transform =
			amount === 0
				? "none"
				: `translate(${(pose.x * amount).toFixed(2)}px, ${(pose.y * amount).toFixed(2)}px) scale(${(1 + (pose.scale - 1) * amount).toFixed(4)})`;
	};

	const render = () => {
		frame = 0;
		const raw = clamp(-hero.getBoundingClientRect().top / distance);
		const remaining = 1 - smooth(raw);
		place(avatar, avatarPose, remaining);
		place(copy, copyPose, remaining);
		mainbox.style.setProperty(
			"--about-surface",
			smooth(clamp((raw - 0.5) / 0.5)).toFixed(3),
		);
		// Extend the card so that it always encloses the moving content.
		mainbox.style.setProperty(
			"--about-surface-extend",
			`${contentBottom(remaining).toFixed(2)}px`,
		);
	};

	const requestRender = () => {
		if (!frame) frame = window.requestAnimationFrame(render);
	};

	const reset = () => {
		window.cancelAnimationFrame(frame);
		frame = 0;
		avatar.style.removeProperty("transform");
		copy.style.removeProperty("transform");
		mainbox.style.removeProperty("--about-surface");
		mainbox.style.removeProperty("--about-surface-extend");
	};

	const measure = () => {
		if (media.matches) {
			reset();
			return;
		}
		// Offsets ignore transforms, so the compact layout can be read at any time.
		const viewport = document.documentElement.clientWidth;
		const stageHeight = hero.offsetHeight;
		const pinTop = Number.parseFloat(getComputedStyle(mainbox).top) || 0;
		const boxLeft = (viewport - mainbox.offsetWidth) / 2;
		const stacked = copy.offsetTop >= avatar.offsetTop + avatar.offsetHeight;
		const centerY = (stageHeight + pinTop) / 2;
		distance = Math.max(1, stageHeight - pinTop - mainbox.offsetHeight);

		const avatarW = avatar.offsetWidth;
		const avatarH = avatar.offsetHeight;
		const copyW = copy.offsetWidth;
		const copyH = copy.offsetHeight;
		let avatarX: number;
		let avatarY: number;
		let copyX: number;
		let copyY: number;
		let avatarScale: number;
		let copyScale: number;

		if (stacked) {
			const room = stageHeight - pinTop;
			copyScale = clamp((viewport - 32) / copyW, 1, 1.16);
			const gap = 36;
			avatarScale = clamp(
				Math.min(
					(viewport * 0.62) / avatarW,
					(room - copyH * copyScale - gap - 48) / avatarH,
				),
				1,
				1.7,
			);
			const total = avatarH * avatarScale + gap + copyH * copyScale;
			avatarX = (viewport - avatarW * avatarScale) / 2;
			copyX = (viewport - copyW * copyScale) / 2;
			avatarY = centerY - total / 2;
			copyY = avatarY + avatarH * avatarScale + gap;
		} else {
			copyScale = clamp(viewport / 940, 1, 1.4);
			avatarScale = clamp(
				Math.min(
					(viewport * 0.28) / avatarW,
					((stageHeight - pinTop) * 0.62) / avatarH,
				),
				1,
				2.1,
			);
			const gap = clamp(viewport * 0.06, 40, 96);
			const total = avatarW * avatarScale + gap + copyW * copyScale;
			avatarX = (viewport - total) / 2;
			copyX = avatarX + avatarW * avatarScale + gap;
			avatarY = centerY - (avatarH * avatarScale) / 2;
			copyY = centerY - (copyH * copyScale) / 2;
		}

		avatarPose = {
			x: avatarX - boxLeft - avatar.offsetLeft,
			y: avatarY - pinTop - avatar.offsetTop,
			scale: avatarScale,
		};
		copyPose = {
			x: copyX - boxLeft - copy.offsetLeft,
			y: copyY - pinTop - copy.offsetTop,
			scale: copyScale,
		};
		const boxHeight = mainbox.offsetHeight;
		const padding =
			Number.parseFloat(getComputedStyle(mainbox).paddingBottom) || 0;
		const bottomOf = (
			top: number,
			height: number,
			pose: Pose,
			amount: number,
		) => top + pose.y * amount + height * (1 + (pose.scale - 1) * amount);
		const avatarTop = avatar.offsetTop;
		const copyTop = copy.offsetTop;
		contentBottom = (amount) =>
			Math.max(
				0,
				Math.max(
					bottomOf(avatarTop, avatarH, avatarPose, amount),
					bottomOf(copyTop, copyH, copyPose, amount),
				) +
					padding -
					boxHeight,
			);
		render();
	};

	// Same one-time reveal as the home page.
	const observer = new IntersectionObserver(
		(entries) => {
			for (const entry of entries) {
				if (!entry.isIntersecting && entry.boundingClientRect.top > 0) continue;
				entry.target.classList.remove("is-waiting");
				observer.unobserve(entry.target);
			}
		},
		{ rootMargin: "0px 0px -12% 0px" },
	);
	if (!media.matches) {
		for (const element of reveals) {
			if (element.dataset.revealReady) {
				if (element.classList.contains("is-waiting")) observer.observe(element);
				continue;
			}
			element.dataset.revealReady = "true";
			if (element.getBoundingClientRect().top < window.innerHeight * 0.88)
				continue;
			element.classList.add("is-waiting");
			observer.observe(element);
		}
	}

	const resizeObserver = new ResizeObserver(measure);
	for (const element of [hero, mainbox, copy]) resizeObserver.observe(element);
	document.addEventListener("scroll", requestRender, {
		passive: true,
		capture: true,
	});
	media.addEventListener("change", measure);
	measure();

	cleanupAboutMotion = () => {
		observer.disconnect();
		resizeObserver.disconnect();
		document.removeEventListener("scroll", requestRender, true);
		media.removeEventListener("change", measure);
		reset();
	};
}
