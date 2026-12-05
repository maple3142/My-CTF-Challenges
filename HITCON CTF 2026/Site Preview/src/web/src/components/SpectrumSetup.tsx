'use client'

import dynamic from 'next/dynamic'

export const SpectrumSetup = dynamic(() => import('./SpectrumSetupInner'), { ssr: false })
